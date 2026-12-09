# Network Log Anomaly Detector (NLAD)

**An AI-Powered Enterprise Solution for Network Log Ingestion, Anomaly Detection, and Tamper-Evident Audit Tracking.**

Built in accordance with **ISO/IEC/IEEE 29148 / IEEE 830 SRS standards** and the Semester Project Proposal for Network Security, Riphah International University.

---

## 🌟 Key Features

1. **High-Throughput Streaming Parsing (`Nlad.Parsing`)**:
   - Ingests **CSV**, **TXT**, and **Syslog** (RFC 3164/5424, IPTables, SSH auth) logs.
   - Stream-based processing handles multi-gigabyte log files without loading the entire file into memory.
   - Auto-detects column mappings and normalizes timestamps to UTC.
   - Resilient against malformed lines and oversized packets without crashing.
   - Computes SHA-256 cryptographic checksums for forensic file integrity.

2. **Multi-Dimensional Feature Engineering (`Nlad.Features`)**:
   - Aggregates sliding/tumbling time windows grouped per Source IP.
   - Extracts numeric behavioral indicators:
     - Request frequency / rate velocity
     - Failed authentication burst count
     - Target port diversity
     - Total byte volume transferred
     - Off-hours / weekend activity ratio
     - Error/drop packet ratios

3. **ML-Powered Detection & Explainability (`Nlad.Detection`)**:
   - **Multivariate PCA-based Anomaly Engine:** Projects multi-dimensional network behaviors onto principal components to calculate distance from learned normal baselines.
   - **Time-Series Spike & Change-Point Detection:** Flags sudden traffic bursts and credential stuffing.
   - **Explainable Attribution:** Breaks down each alert into contributing Z-scores explaining *why* an event was flagged.
   - **Responsible Security Classification:** Classifies events into *possible behaviors* (e.g. *Possible Brute-Force*, *Port Scanning Pattern*, *Unusual Data Transfer*), never unverified confirmed attacks.

4. **Tamper-Evident Cryptographic Audit Trail (`Nlad.Sync`)**:
   - Implements **SHA-256 hash chaining** across all user actions (Logins, File Imports, Anomaly Runs, Export Reports, Setting Changes).
   - Each event contains a HMAC-SHA256 signature and embeds `PrevHash = SHA-256(previous_event)`.
   - Protects against malicious insider tampering (**Misuse Case MU-02**): altering any past record breaks the chain and triggers tamper alerts.
   - Durable local outbox queue for offline resilience with automated sync to the Vendor Control Server (VCS).

5. **Security & Hardening**:
   - **Formula Injection Mitigation (SEC-APP-01):** Exported CSV cells starting with `=`, `+`, `-`, `@` are automatically sanitized.
   - **Tenant Isolation:** Client queries strictly partitioned by Tenant ID.
   - **Strict Offline Grace Period:** Enforces a 7-day offline usage limit before re-validation.

6. **Modern Desktop Interface (`Nlad.Client.Wpf`)**:
   - Dark-themed executive dashboard matching the project specification.
   - KPI metrics: *Total Logs*, *Normal Events*, *Anomalies Detected*, *High-Risk Events*.
   - Dynamic *Top Suspicious IPs* ranking.
   - Adjustable sensitivity threshold slider.
   - One-click PDF / CSV executive report generation.

---

## 📁 Repository Structure

```
├── Nlad.sln                         # Visual Studio master solution file
├── src/
│   ├── Nlad.Core/                   # Domain entities, enums, and interfaces
│   │   ├── Models/                  # NetworkLogEvent, AnomalyScore, AuditRecord, Entities
│   │   ├── Interfaces/              # ILogParser, IAnomalyDetector, IAuditSink, etc.
│   │   └── Services/                # ReportExporter with CSV formula protection
│   ├── Nlad.Parsing/                # Streaming CSV, Syslog, and text parsers
│   ├── Nlad.Features/               # Time-windowed feature extraction engine
│   ├── Nlad.Detection/              # Multivariate PCA and Spike Anomaly Detector
│   ├── Nlad.Sync/                   # Hash-chained audit logger and license manager
│   ├── Nlad.Client.Wpf/             # WPF MVVM Desktop User Interface
│   ├── Nlad.Server.Data/            # VCS EF Core / SQL Server database context
│   ├── Nlad.Server.Api/             # VCS REST API (Licensing & Ingestion)
│   └── Nlad.Cli/                    # Command-line testing and evaluation runner
├── tests/
│   └── Nlad.Tests/                  # Comprehensive xUnit test suite (Parsing, ML, MU-02)
├── data/
│   └── samples/                     # Synthetic baseline & attack simulation logs
│       ├── sample_network_logs.csv  # Contains normal traffic + brute force + port scan + exfil
│       └── sample_auth_syslog.log   # Contains SSH brute force and accepted logins
```

---

## 🚀 How to Build and Run

### Option 1: Visual Studio 2022
1. Open `Nlad.sln` in **Visual Studio 2022**.
2. Right-click on `Nlad.Client.Wpf` (or `Nlad.Cli`) and select **Set as Startup Project**.
3. Press **F5** to build and run.

### Option 2: .NET CLI
```bash
# Build the solution
dotnet build Nlad.sln

# Run unit tests (including security misuse tests)
dotnet test tests/Nlad.Tests/Nlad.Tests.csproj

# Run CLI detector against sample dataset
dotnet run --project src/Nlad.Cli/Nlad.Cli.csproj
```

---

## 🧪 Testing and Verification

The test project in `tests/Nlad.Tests` provides automated coverage for:
- `CsvParserTests`: Streaming parse accuracy and recovery from corrupt/malformed lines.
- `SyslogParserTests`: Auth and firewall regex extraction for IPs, ports, and usernames.
- `FeatureExtractionTests`: Sliding time window aggregation correctness.
- `AnomalyDetectionTests`: Correct severity scoring for normal vs. brute-force vs. port scan patterns.
- `SecurityMisuseTests`:
  - **MU-02**: Tamper detection test confirming that modifying an audit record breaks the chain.
  - **SEC-APP-01**: Sanitization of spreadsheet formula injection payloads.
