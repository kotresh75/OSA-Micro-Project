# MedSafe — Hospital ICU & Equipment Manager

A real-world Operating Systems application demonstrating **Banker's Algorithm for Deadlock Avoidance**, built with a **C11 POSIX-socket HTTP server** and a full-width web dashboard.

Instead of manually stepping through a textbook matrix, doctors and nurses interact with a normal hospital dashboard while the C backend runs **Banker's Algorithm automatically** on every resource request.

## Features

- **Real-World Hospital Workflow**:
  - **Live Equipment Pool** with visual slot indicators for **ICU Beds (`10`)**, **Ventilators (`5`)**, and **Doctors (`7`)**.
  - **Active Wards & Cases Board** with priority badges (`CRITICAL`, `HIGH`, `NORMAL`), quick **`+1 Bed` / `+1 Vent` / `+1 Doc`** requests, custom **Request More…**, and **Discharge**.
  - **Admit New Case** modal to add emergency cases with an estimated maximum equipment plan.
- **Automatic Deadlock Avoidance (C Backend)**:
  - **Granted (Safe)**: Immediately assigns equipment if the system remains in a safe state.
  - **Wait (Unavailable)**: Adds the request to the **Waiting List** when resources are not currently free.
  - **Unsafe (Denied & Rolled Back)**: Tentatively tests allocation, detects deadlock risk, rolls back the state, and queues the request.
  - **Exceeded Max (Rejected)**: Blocks requests that exceed the case's remaining `Need`.
  - **Auto-Grant on Discharge**: Releasing a discharged case's equipment automatically re-evaluates and grants pending queued requests that are now safe.
- **Optional OS / Banker's View**: Click **OS / Banker's View** in the top bar to inspect the underlying `Allocation | Max | Need` table, safe sequence, and step-by-step animated safety check.
- **Live Activity Feed**: Logs every admission, assignment, wait, rollback, and discharge in real time.

## Project Structure

```text
.
├── hospital_banker.c   # C11 HTTP server & Banker's Algorithm engine
├── hospital_ui.html    # Full-width hospital web dashboard (no external dependencies)
├── hospital_banker     # Compiled executable
└── README.md
```

## Build & Run

Compile with GCC (Linux/POSIX):

```bash
gcc -Wall -Wextra -Werror -std=c11 hospital_banker.c -o hospital_banker
```

Run the server:

```bash
./hospital_banker
```

Then open **http://127.0.0.1:8080** in your browser.

To use a different port:

```bash
./hospital_banker 9090
```

## API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Serves the web dashboard (`hospital_ui.html`) |
| `GET` | `/api/state` | Returns current hospital state, queue, safety trace, and logs as JSON |
| `POST` | `/api/request?pid=&b=&v=&d=` | Evaluates a resource request using Banker's Algorithm |
| `POST` | `/api/discharge?pid=` | Discharges a case, frees its resources, and retries the waiting list |
| `POST` | `/api/admit?name=&priority=&b=&v=&d=` | Admits a new emergency case with its max claim |
| `POST` | `/api/retry-queue` | Manually re-evaluates queued requests |
| `POST` | `/api/queue-remove?qid=` | Cancels a waiting-list entry |
| `POST` | `/api/reset` | Resets the hospital to its initial state |

## Initial Dataset

The default seed uses the classic `Total = (10, 5, 7)` dataset (`Available = (3, 3, 2)`):

| ID | Case / Ward | Priority | Allocation (`B V D`) | Max (`B V D`) | Need (`B V D`) |
| :--- | :--- | :--- | :---: | :---: | :---: |
| `P0` | ER-Trauma Team | `CRITICAL` | `0 1 0` | `7 5 3` | `7 4 3` |
| `P1` | ICU-Cardiac Care | `CRITICAL` | `2 0 0` | `3 2 2` | `1 2 2` |
| `P2` | Post-Op Surgery Ward | `HIGH` | `3 0 2` | `9 0 2` | `6 0 0` |
| `P3` | Acute Resp. Unit | `HIGH` | `2 1 1` | `2 2 2` | `0 1 1` |
| `P4` | Pediatric Critical Care | `NORMAL` | `0 0 2` | `4 3 3` | `4 3 1` |

Initial safe sequence: **`< P1 → P3 → P4 → P0 → P2 >`**.
