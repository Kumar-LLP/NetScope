import asyncio
import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.core.config import settings
from app.core.database import init_db
from app.api.endpoints import router as api_router
from app.monitoring.traffic import traffic_monitor

logger = logging.getLogger("netscope.main")

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: Initialize SQLite WAL database and seed devices into memory & auditor
    await init_db()
    try:
        from app.core.database import AsyncSessionLocal
        from app.models.entities import NetworkDeviceModel
        from app.security.auditor import security_auditor
        from app.api.endpoints import _cached_devices
        from app.schemas.network import DeviceSchema
        from sqlalchemy import select

        async with AsyncSessionLocal() as session:
            res = await session.execute(select(NetworkDeviceModel))
            db_devs = res.scalars().all()
            security_auditor.load_history_from_devices([
                {"ip": d.ip_address, "mac": d.mac_address, "first_seen": d.first_seen}
                for d in db_devs
            ])
            _cached_devices.clear()
            _cached_devices.extend([
                DeviceSchema(
                    id=d.id,
                    ip=d.ip_address,
                    ipv6_address=d.ipv6_address,
                    mac=d.mac_address,
                    vendor=d.vendor or "Unknown",
                    hostname=d.hostname,
                    custom_name=d.custom_name,
                    notes=d.notes,
                    category=d.category or "workstation",
                    is_trusted=bool(d.is_trusted),
                    is_gateway=bool(d.is_gateway),
                    is_local_host=bool(d.is_local_host),
                    status=d.status or "offline",
                    missed_scans=int(d.missed_scans or 0),
                    evidence_type=d.last_evidence_type,
                    first_seen=d.first_seen,
                    last_seen=d.last_seen
                )
                for d in db_devs
            ])
            # Load saved anomaly thresholds if present
            from app.models.entities import ApplicationSettingsModel
            from app.security.anomaly import anomaly_detector
            import json
            res_th = await session.execute(select(ApplicationSettingsModel).where(ApplicationSettingsModel.key == "anomaly_thresholds"))
            th_row = res_th.scalars().first()
            if th_row and th_row.value:
                try:
                    data = json.loads(th_row.value)
                    anomaly_detector.tune_thresholds(**data)
                except Exception as e:
                    logger.warning(f"Failed to parse saved anomaly thresholds on startup: {e}")
    except Exception as e:
        logger.warning(f"Startup device/settings cache hydration failed: {e}", exc_info=True)

    # Log startup packet capture privilege diagnostic cleanly without crashing
    from app.network.packet_analysis import packet_analyzer
    pcap_supported, pcap_reason = packet_analyzer.is_supported()
    if not pcap_supported:
        logger.warning(
            f"[Privilege Check] Live packet sniffing unavailable ({pcap_reason}). "
            "NetScope started safely in zero-admin diagnostics mode; offline .pcap inspection remains available."
        )
    else:
        logger.info(f"[Privilege Check] Live packet capture ready: {pcap_reason}")

    from app.monitoring.presence import presence_monitor
    monitor_task = asyncio.create_task(traffic_monitor.start_loop())
    presence_task = asyncio.create_task(presence_monitor.start_loop())
    yield
    # Shutdown: Stop traffic monitor, presence monitor, and packet analyzer cleanly
    presence_monitor.stop_loop()
    traffic_monitor.stop_loop()
    packet_analyzer.stop_capture()
    for t in (presence_task, monitor_task):
        t.cancel()
        try:
            await t
        except asyncio.CancelledError:
            pass

app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description="Professional Network Intelligence & Cybersecurity Monitoring Platform",
    lifespan=lifespan
)

@app.exception_handler(Exception)
async def global_safe_exception_handler(request: Request, exc: Exception):
    """Prevents raw stack traces or internal details from leaking in unhandled 500 responses."""
    logger.error(f"Unhandled exception on {request.method} {request.url.path}: {exc}", exc_info=True)
    return JSONResponse(
        status_code=500,
        content={"detail": "An internal server error occurred while processing the request."}
    )

# Security Headers Middleware
@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    if settings.ENABLE_SECURITY_HEADERS:
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    return response

# Configure Tightened CORS Policy
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-Requested-With"],
)

# Mount REST API
app.include_router(api_router, prefix=settings.API_PREFIX)

# WebSocket for real-time telemetry streaming
@app.websocket("/ws/network")
async def websocket_network_endpoint(websocket: WebSocket):
    await traffic_monitor.connect_client(websocket)
    try:
        while True:
            # Keep connection open; receive client pings if any
            await websocket.receive_text()
    except WebSocketDisconnect:
        traffic_monitor.disconnect_client(websocket)
    except Exception:
        traffic_monitor.disconnect_client(websocket)

# WebSocket for live rate-limited packet stream
@app.websocket("/ws/packets")
async def websocket_packets_endpoint(websocket: WebSocket):
    from app.network.packet_analysis import packet_analyzer
    await packet_analyzer.connect_ws_client(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        packet_analyzer.disconnect_ws_client(websocket)
    except Exception:
        packet_analyzer.disconnect_ws_client(websocket)

@app.get("/")
async def root():
    return {
        "product": "NetScope",
        "tagline": "See Your Network. Understand Your Connections. Detect Potential Risks.",
        "version": settings.VERSION,
        "docs": "/docs",
        "health": "/api/health"
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host=settings.HOST, port=settings.PORT, reload=True)
