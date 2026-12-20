# DRISHTI — Person 4 Frontend Integration Guide: Threat Intelligence & Alerts

This guide documents the REST APIs, WebSocket streams, and data structures provided by the **Threat Detection & Intelligence Engine (Person 3)** for consumption by the **Frontend Dashboard & Visualization (Person 4)**.

---

## 1. Authentication & Multi-Tenant Context
Every API request must include the tenant identifier header:
```http
X-Tenant-ID: <tenant_id>
```
*Default tenant in local environment*: `tenant-apex-001`.
Cross-tenant access attempts are strictly blocked with HTTP `403 Forbidden`.

---

## 2. Real-Time Alert Feeds (WebSockets)
Connect to the central WebSocket stream:
```javascript
const ws = new WebSocket(`ws://${backendHost}/ws/events?tenant_id=${currentTenant}`);

ws.onmessage = (event) => {
  const payload = JSON.parse(event.data);
  if (payload.type === "NEW_ALERT") {
    // Real-time security alert dispatched from Threat Intelligence Engine
    console.log("New alert generated:", payload.data);
    displayNotification(payload.data);
  }
};
```

### `NEW_ALERT` Payload Example
```json
{
  "type": "NEW_ALERT",
  "data": {
    "alert_id": "alt-4c8d92f1b0a3",
    "tenant_id": "tenant-apex-001",
    "title": "SSH Authentication Brute Force",
    "threat_category": "SSH",
    "severity": "high",
    "risk_score": 75.0,
    "confidence": 0.90,
    "description": "Observed 5 failed SSH logins from IP 198.51.100.11 targeting asset ssh-001",
    "summary": "HIGH threat detected on ssh-001 from 198.51.100.11",
    "source_ip": "198.51.100.11",
    "asset_id": "ssh-001",
    "session_id": "sess-9a1b2c",
    "attacker_id": "atk-tenant-apex-001-198-51-100-11",
    "related_event_ids": ["evt-1", "evt-2", "evt-3"],
    "mitre_techniques": [
      {
        "technique_id": "T1110.001",
        "name": "Password Guessing",
        "tactic": "Credential Access",
        "confidence": 0.90
      }
    ],
    "evidence": {
      "failure_count": 5,
      "source_ip": "198.51.100.11"
    },
    "recommended_actions": [
      "Block source IP at edge firewall or security group.",
      "Inspect Cowrie HoneyFS command audit logs for harvested credentials."
    ],
    "status": "new",
    "created_at": "2026-11-20T22:30:00Z",
    "updated_at": "2026-11-20T22:30:00Z"
  }
}
```

---

## 3. Security Alert REST Endpoints

### A. List and Filter Alerts
- **Endpoint**: `GET /api/alerts`
- **Query Parameters**:
  - `page` (int, default `1`): Page number.
  - `page_size` / `limit` (int, default `50`): Items per page.
  - `severity` (string): `low`, `medium`, `high`, `critical`.
  - `threat_category` (string): `SSH`, `FTP`, `HTTP`, `DATABASE`, `HONEYTOKEN`.
  - `status` (string): `new`, `acknowledged`, `investigating`, `resolved`.
  - `source_ip` (string): Filter by attacker IP.
  - `asset_id` (string): Filter by targeted decoy asset.
- **Response**:
```json
{
  "total": 42,
  "page": 1,
  "page_size": 20,
  "total_pages": 3,
  "limit": 20,
  "items": [ ... ]
}
```

### B. Get Alert Details
- **Endpoint**: `GET /api/alerts/{alert_id}`
- **Response**: Complete `SecurityAlertResponse` object.

### C. Update Alert Triage Status
- **Endpoint**: `PATCH /api/alerts/{alert_id}`
- **Request Body**:
```json
{
  "status": "investigating",
  "summary": "Analyst investigating lateral movement attempt.",
  "recommended_actions": [
    "Firewall rule added: blocked IP 198.51.100.11"
  ]
}
```

---

## 4. Threat Intelligence Visualization Endpoints

### A. High-Level Threat Posture Overview
- **Endpoint**: `GET /api/intelligence/overview`
- **Use in Dashboard**: Top KPI cards, donut charts for severity, and kill chain progression bar charts.
- **Response**:
```json
{
  "tenant_id": "tenant-apex-001",
  "total_alerts": 12,
  "active_threats": 9,
  "average_risk_score": 68.4,
  "severity_breakdown": {
    "low": 2,
    "medium": 4,
    "high": 4,
    "critical": 2
  },
  "top_techniques": [
    { "technique_id": "T1110.001", "count": 8 },
    { "technique_id": "T1078", "count": 2 }
  ],
  "kill_chain_breakdown": {
    "RECONNAISSANCE": 5,
    "INITIAL_ACCESS": 3,
    "LATERAL_MOVEMENT": 2,
    "EXFILTRATION": 1
  },
  "active_attackers": 4
}
```

### B. MITRE ATT&CK Matrix Heatmap
- **Endpoint**: `GET /api/intelligence/mitre-matrix`
- **Use in Dashboard**: Enterprise ATT&CK matrix view.
- **Response**:
```json
{
  "total_techniques_detected": 4,
  "tactics": {
    "Credential Access": [
      {
        "technique_id": "T1110.001",
        "technique_name": "Password Guessing",
        "tactic": "Credential Access",
        "count": 4,
        "confidence_avg": 0.90
      }
    ],
    "Initial Access": [
      {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic": "Initial Access",
        "count": 1,
        "confidence_avg": 0.95
      }
    ]
  }
}
```

### C. Cross-Asset Correlated Sequences
- **Endpoint**: `GET /api/intelligence/correlation/sequences`
- **Use in Dashboard**: Attack graph visualizations and multi-stage campaign views.
- **Response**:
```json
{
  "total_sequences": 2,
  "sequences": [
    {
      "sequence_id": "seq-9b8a7c6d5e4f",
      "tenant_id": "tenant-apex-001",
      "attacker_id": "atk-tenant-apex-001-198-51-100-50",
      "source_ip": "198.51.100.50",
      "started_at": "2026-11-20T21:45:00Z",
      "last_updated": "2026-11-20T22:15:00Z",
      "stages": ["RECONNAISSANCE", "INITIAL_ACCESS", "LATERAL_MOVEMENT"],
      "assets_involved": ["ssh-decoy-01", "ftp-decoy-01"],
      "event_count": 8,
      "narrative_summary": "Adversary from IP 198.51.100.50 initiated activity targeting SSH, FTP across decoy assets [ssh-decoy-01, ftp-decoy-01]. Observed attack progression: RECONNAISSANCE -> INITIAL_ACCESS -> LATERAL_MOVEMENT.",
      "risk_score": 88.0
    }
  ]
}
```

### D. Attacker Story & Behavioral Narrative
- **Endpoint**: `GET /api/intelligence/attackers/{attacker_id}/narrative`
- **Use in Dashboard**: Threat Actor profile drill-down card.
- **Response**:
```json
{
  "attacker_id": "atk-tenant-apex-001-198-51-100-50",
  "tenant_id": "tenant-apex-001",
  "source_ip": "198.51.100.50",
  "sophistication": "Advanced Persistent Threat (APT)",
  "risk_score": 88.0,
  "severity": "critical",
  "story": "Adversary from IP 198.51.100.50 initiated activity targeting SSH, FTP across decoy assets. Observed attack progression: RECONNAISSANCE -> INITIAL_ACCESS -> LATERAL_MOVEMENT.",
  "stages_observed": ["RECONNAISSANCE", "INITIAL_ACCESS", "LATERAL_MOVEMENT"],
  "targeted_assets": ["ssh-decoy-01", "ftp-decoy-01"],
  "recommendations": [
    "Block IP 198.51.100.50 at network edge.",
    "Review credentials targeted: ['root', 'svc_backup'].",
    "CRITICAL: Revoke triggered canary credentials immediately."
  ]
}
```

### E. Attacker Milestone Activity Timeline
- **Endpoint**: `GET /api/intelligence/attackers/{attacker_id}/timeline`
- **Use in Dashboard**: Vertical chronological attack timeline.
- **Response**:
```json
{
  "attacker_id": "atk-tenant-apex-001-198-51-100-50",
  "tenant_id": "tenant-apex-001",
  "source_ip": "198.51.100.50",
  "first_seen": "2026-11-20T21:45:00Z",
  "last_seen": "2026-11-20T22:15:00Z",
  "milestones": [
    {
      "timestamp": "2026-11-20T21:45:10Z",
      "event_id": "evt-101",
      "asset_id": "ssh-decoy-01",
      "source_service": "ssh",
      "event_type": "login_failed",
      "stage": "ATTACK_ACTIVITY",
      "summary": "login_failed on ssh",
      "severity": "low"
    }
  ]
}
```
