import React, { createContext, useContext } from 'react';
import { useTelemetry, PresenceWsStatus } from './useTelemetry';
import { TelemetryPayload, PresenceEvent } from '../types/network';

interface TelemetryContextValue {
  telemetry: TelemetryPayload | null;
  history: any[];
  isConnected: boolean;
  reconnectCount: number;
  lastPresenceEvent: PresenceEvent | null;
  presenceWsStatus: PresenceWsStatus | null;
}

const TelemetryContext = createContext<TelemetryContextValue>({
  telemetry: null,
  history: [],
  isConnected: false,
  reconnectCount: 0,
  lastPresenceEvent: null,
  presenceWsStatus: null,
});

export const TelemetryProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const value = useTelemetry();
  return <TelemetryContext.Provider value={value}>{children}</TelemetryContext.Provider>;
};

export function useSharedTelemetry(): TelemetryContextValue {
  return useContext(TelemetryContext);
}
