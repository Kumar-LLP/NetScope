import json
import logging
import asyncio
import smtplib
from email.mime.text import MIMEText
from typing import Optional, Dict, Any, List
from datetime import datetime, timezone
import httpx
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession
from app.models.entities import AlertNotificationModel, ApplicationSettingsModel
from app.schemas.network import AlertPreferencesSchema, AlertNotificationSchema

logger = logging.getLogger("netscope.alerts")

SEVERITY_LEVELS = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4
}

class AlertManager:
    """
    Central Alert and Notification Management Engine.
    Dispatches explainable alert notifications to configured Webhook endpoints
    and SMTP email channels based on configurable severity thresholds.
    """

    async def get_preferences(self, db: AsyncSession) -> AlertPreferencesSchema:
        """Retrieves operator notification preferences from application settings."""
        res = await db.execute(
            select(ApplicationSettingsModel).where(ApplicationSettingsModel.key == "alert_preferences")
        )
        rec = res.scalars().first()
        if rec and rec.value:
            try:
                data = json.loads(rec.value)
                return AlertPreferencesSchema(**data)
            except Exception as e:
                logger.warning(f"Error parsing stored alert preferences: {e}")
        return AlertPreferencesSchema()

    async def update_preferences(self, prefs: AlertPreferencesSchema, db: AsyncSession) -> AlertPreferencesSchema:
        """Persists updated operator notification preferences."""
        json_val = json.dumps(prefs.model_dump())
        res = await db.execute(
            select(ApplicationSettingsModel).where(ApplicationSettingsModel.key == "alert_preferences")
        )
        rec = res.scalars().first()
        if rec:
            rec.value = json_val
        else:
            rec = ApplicationSettingsModel(
                key="alert_preferences",
                value=json_val,
                description="Notification preferences for webhook and email alerting"
            )
            db.add(rec)
        await db.commit()
        return prefs

    async def _send_webhook(self, url: str, payload: Dict[str, Any]) -> bool:
        """Asynchronously dispatches webhook notification via HTTP POST."""
        try:
            async with httpx.AsyncClient(timeout=3.5) as client:
                resp = await client.post(url, json=payload)
                return resp.is_success
        except Exception as e:
            logger.warning(f"Webhook dispatch failed to {url}: {e}")
            return False

    def _send_email_sync(self, host: str, port: int, user: Optional[str], password: Optional[str], recipient: str, title: str, body: str) -> bool:
        """Synchronous SMTP dispatch executed in worker thread."""
        try:
            msg = MIMEText(body)
            msg["Subject"] = f"[NetScope Alert] {title}"
            msg["From"] = user or f"netscope@localhost"
            msg["To"] = recipient

            if port == 465:
                with smtplib.SMTP_SSL(host, port, timeout=5.0) as server:
                    if user and password:
                        server.login(user, password)
                    server.send_message(msg)
            else:
                with smtplib.SMTP(host, port, timeout=5.0) as server:
                    if port == 587:
                        server.starttls()
                    if user and password:
                        server.login(user, password)
                    server.send_message(msg)
            return True
        except Exception as e:
            logger.warning(f"SMTP dispatch failed: {e}")
            return False

    async def dispatch_alert(
        self,
        title: str,
        message: str,
        severity: str = "high",
        alert_type: str = "security",
        target: Optional[str] = None,
        source: str = "netscope_engine",
        db: Optional[AsyncSession] = None
    ) -> AlertNotificationModel:
        """
        Creates a persistent alert record and dispatches notifications if enabled and
        the alert severity meets or exceeds the configured minimum threshold.
        """
        now = datetime.now(timezone.utc)
        record = AlertNotificationModel(
            alert_type=alert_type,
            severity=severity,
            title=title,
            message=message,
            target=target,
            source=source,
            status="active",
            dispatched_webhook=False,
            dispatched_email=False,
            created_at=now
        )

        if db:
            db.add(record)
            await db.flush()

            # Check preferences
            prefs = await self.get_preferences(db)
            sev_rank = SEVERITY_LEVELS.get(severity.lower(), 2)
            threshold_rank = SEVERITY_LEVELS.get(prefs.min_severity.lower(), 3)

            if sev_rank >= threshold_rank:
                payload = {
                    "alert_id": record.id,
                    "title": title,
                    "severity": severity,
                    "message": message,
                    "target": target,
                    "source": source,
                    "timestamp": now.isoformat()
                }

                if prefs.webhook_url and prefs.webhook_url.startswith(("http://", "https://")):
                    record.dispatched_webhook = await self._send_webhook(prefs.webhook_url, payload)

                if prefs.email_enabled and prefs.smtp_host and prefs.recipient_email:
                    record.dispatched_email = await asyncio.to_thread(
                        self._send_email_sync,
                        prefs.smtp_host,
                        prefs.smtp_port,
                        prefs.smtp_user,
                        prefs.smtp_password,
                        prefs.recipient_email,
                        title,
                        message
                    )

            await db.commit()

        return record

    async def send_test_alert(self, db: AsyncSession) -> Dict[str, Any]:
        """Dispatches a test notification using currently configured channels."""
        prefs = await self.get_preferences(db)
        webhook_status = "disabled"
        email_status = "disabled"

        payload = {
            "test": True,
            "title": "NetScope Test Alert Notification",
            "message": "This is a test notification from your NetScope platform.",
            "timestamp": datetime.now(timezone.utc).isoformat()
        }

        if prefs.webhook_url and prefs.webhook_url.startswith(("http://", "https://")):
            success = await self._send_webhook(prefs.webhook_url, payload)
            webhook_status = "delivered" if success else "failed"

        if prefs.email_enabled and prefs.smtp_host and prefs.recipient_email:
            success = await asyncio.to_thread(
                self._send_email_sync,
                prefs.smtp_host,
                prefs.smtp_port,
                prefs.smtp_user,
                prefs.smtp_password,
                prefs.recipient_email,
                "NetScope Test Alert",
                "This is a test notification confirming your NetScope SMTP configuration."
            )
            email_status = "delivered" if success else "failed"

        return {
            "status": "completed",
            "webhook_result": webhook_status,
            "email_result": email_status,
            "message": "Test notification executed."
        }

alert_manager = AlertManager()
