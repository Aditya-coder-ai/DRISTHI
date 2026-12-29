/**
 * Real-time stream adapter that plugs into DRISHTI's existing DashboardStore
 * WebSocket feed (/ws/events) and pairs it with a toggleable Play/Pause
 * Mock Live Stream generator for standalone inspection and demos.
 */

import type { DashboardStore } from '../../../dashboard/store';
import { adaptWsEventToSecurityEvents } from '../engine/ingest';
import { createMockLiveEvent } from '../mock/mockDataset';
import type { ThreatGraphState } from './graphState';

const MOCK_INTERVAL_MS = 2600;

export interface LiveStreamController {
  startMock(): void;
  pauseMock(): void;
  toggleMock(): void;
  isMockPlaying(): boolean;
  syncSourceLabel(): void;
  destroy(): void;
}

export function createThreatGraphLiveStream(
  store: DashboardStore,
  graphState: ThreatGraphState,
): LiveStreamController {
  let mockTimer = 0;

  const syncSourceLabel = () => {
    const s = store.getState();
    const wsConnected = s.mode === 'live';
    const sourceLabel = wsConnected
      ? `LIVE · ${s.hostLabel}`
      : 'DEMO · RFC 5737';
    graphState.setStreamStatus({ wsConnected, sourceLabel });
  };

  const unsubState = store.subscribeState(() => {
    syncSourceLabel();
  });

  const unsubWs = store.subscribeWs((wsEvent) => {
    const mapped = adaptWsEventToSecurityEvents(wsEvent);
    if (mapped.length) {
      graphState.appendLiveEvents(mapped);
    }
  });

  const startMock = () => {
    if (mockTimer) return;
    graphState.setStreamStatus({ mockPlaying: true });
    // Emit one immediate event so the analyst sees instant visual feedback
    graphState.appendLiveEvents([createMockLiveEvent()]);
    mockTimer = window.setInterval(() => {
      graphState.appendLiveEvents([createMockLiveEvent()]);
    }, MOCK_INTERVAL_MS);
  };

  const pauseMock = () => {
    if (mockTimer) {
      window.clearInterval(mockTimer);
      mockTimer = 0;
    }
    graphState.setStreamStatus({ mockPlaying: false });
  };

  const toggleMock = () => {
    if (mockTimer) pauseMock();
    else startMock();
  };

  syncSourceLabel();

  return {
    startMock,
    pauseMock,
    toggleMock,
    isMockPlaying: () => mockTimer !== 0,
    syncSourceLabel,
    destroy() {
      pauseMock();
      unsubWs();
      unsubState();
    },
  };
}
