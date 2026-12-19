# Banker's Algorithm Visualizer

An interactive **Banker's Algorithm for Deadlock Avoidance** website powered by a **C11 HTTP server**.

## Features

- **Safety Algorithm**: Automatically computes `Need = Max - Allocation` and checks whether a safe execution sequence exists.
- **Step-by-Step Animation**: Click **Animate** or **Step** to watch `Need ≤ Work` checks and see `Work` grow as each process finishes.
- **Resource-Request Algorithm**: Test requests for any process and see all 4 cases (**Granted**, **Wait**, **Unsafe Rollback**, **Error**).
- **Custom Matrix Input**: Enter any custom number of processes (`1–10`) and resource types (`1–6`) to test textbook or exam problems.
- **Finish Process**: Mark a process finished to release its allocated resources back to `Available`.

## Project Structure

```text
.
├── bankers_server.c   # C11 POSIX-socket HTTP server & Banker's Algorithm engine
├── index.html         # Full-width Banker's Algorithm web interface
└── README.md
```

## Build & Run

```bash
gcc -Wall -Wextra -Werror -std=c11 bankers_server.c -o bankers_server
./bankers_server
```

Open **http://127.0.0.1:8080** in your browser (or pass a custom port, e.g. `./bankers_server 9090`).

## Default Example (`5 × 3`)

- **Total**: `A = 10, B = 5, C = 7`
- **Available**: `A = 3, B = 3, C = 2`
- **Safe Sequence**: `< P1 → P3 → P4 → P0 → P2 >`
