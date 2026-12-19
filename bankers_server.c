#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <ctype.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define MAX_P 10
#define MAX_R 6
#define MAX_TRACE 128
#define MAX_LOGS 30
#define MSG_LEN 240
#define DEFAULT_PORT 8080
#define REQ_BUF_SIZE 8192
#define RESP_BUF_SIZE 131072

typedef struct {
    int pid;
    int pass;
    int need[MAX_R];
    int work_before[MAX_R];
    int work_after[MAX_R];
    bool passed;
} SafetyStep;

typedef struct {
    char outcome[16];
    char message[MSG_LEN];
} LogEntry;

typedef struct {
    int n; /* number of processes */
    int m; /* number of resource types */
    int allocation[MAX_P][MAX_R];
    int max[MAX_P][MAX_R];
    int need[MAX_P][MAX_R];
    int available[MAX_R];
    int total[MAX_R];
    bool finished[MAX_P];

    bool safe;
    int safe_seq[MAX_P];
    int safe_len;

    SafetyStep trace[MAX_TRACE];
    int trace_count;

    LogEntry logs[MAX_LOGS];
    int log_count;
} BankerState;

static BankerState g_state;

static void add_log(BankerState *s, const char *outcome, const char *msg) {
    if (s->log_count == MAX_LOGS) {
        memmove(&s->logs[0], &s->logs[1], sizeof(LogEntry) * (MAX_LOGS - 1));
        s->log_count--;
    }
    LogEntry *e = &s->logs[s->log_count++];
    snprintf(e->outcome, sizeof(e->outcome), "%s", outcome);
    snprintf(e->message, sizeof(e->message), "%s", msg);
}

static void json_escape(const char *src, char *dst, size_t cap) {
    size_t j = 0;
    for (size_t i = 0; src[i] != '\0' && j + 2 < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            dst[j++] = '\\';
            dst[j++] = (char)c;
        } else if (c >= 32) {
            dst[j++] = (char)c;
        }
    }
    dst[j] = '\0';
}

static void append_fmt(char *buf, size_t cap, size_t *len, const char *fmt, ...) {
    if (*len >= cap) return;
    va_list args;
    va_start(args, fmt);
    int n = vsnprintf(buf + *len, cap - *len, fmt, args);
    va_end(args);
    if (n > 0) {
        *len += ((size_t)n < cap - *len) ? (size_t)n : (cap - *len - 1);
    }
}

static void recompute_derived(BankerState *s) {
    for (int j = 0; j < s->m; j++) {
        int sum = 0;
        for (int i = 0; i < s->n; i++) {
            s->need[i][j] = s->max[i][j] - s->allocation[i][j];
            sum += s->allocation[i][j];
        }
        s->total[j] = s->available[j] + sum;
    }
}

static bool run_safety_algorithm(const BankerState *s, int safe_seq[MAX_P], int *safe_len,
                                 SafetyStep trace[MAX_TRACE], int *trace_len) {
    int work[MAX_R];
    bool finish[MAX_P];
    int active = 0;

    for (int j = 0; j < s->m; j++) {
        work[j] = s->available[j];
    }
    for (int i = 0; i < s->n; i++) {
        finish[i] = s->finished[i];
        if (!finish[i]) active++;
    }

    int count = 0;
    int tlen = 0;
    int pass = 0;

    while (count < active) {
        bool found = false;
        pass++;

        for (int i = 0; i < s->n; i++) {
            if (finish[i]) continue;

            bool ok = true;
            for (int j = 0; j < s->m; j++) {
                if (s->need[i][j] > work[j]) {
                    ok = false;
                    break;
                }
            }

            int wb[MAX_R];
            memcpy(wb, work, sizeof(work));

            if (ok) {
                for (int j = 0; j < s->m; j++) {
                    work[j] += s->allocation[i][j];
                }
                finish[i] = true;
                safe_seq[count++] = i;
                found = true;
            }

            if (trace && tlen < MAX_TRACE) {
                SafetyStep *st = &trace[tlen++];
                st->pid = i;
                st->pass = pass;
                memcpy(st->need, s->need[i], sizeof(st->need));
                memcpy(st->work_before, wb, sizeof(wb));
                memcpy(st->work_after, work, sizeof(work));
                st->passed = ok;
            }
        }

        if (!found) {
            *safe_len = count;
            if (trace_len) *trace_len = tlen;
            return false;
        }
    }

    *safe_len = count;
    if (trace_len) *trace_len = tlen;
    return true;
}

static void refresh_safety(BankerState *s) {
    s->safe = run_safety_algorithm(s, s->safe_seq, &s->safe_len, s->trace, &s->trace_count);
}

static void load_default_state(BankerState *s) {
    memset(s, 0, sizeof(*s));
    s->n = 5;
    s->m = 3;

    const int init_alloc[5][3] = {
        {0, 1, 0},
        {2, 0, 0},
        {3, 0, 2},
        {2, 1, 1},
        {0, 0, 2},
    };
    const int init_max[5][3] = {
        {7, 5, 3},
        {3, 2, 2},
        {9, 0, 2},
        {2, 2, 2},
        {4, 3, 3},
    };
    const int init_avail[3] = {3, 3, 2};

    for (int i = 0; i < 5; i++) {
        for (int j = 0; j < 3; j++) {
            s->allocation[i][j] = init_alloc[i][j];
            s->max[i][j] = init_max[i][j];
        }
    }
    for (int j = 0; j < 3; j++) {
        s->available[j] = init_avail[j];
    }

    recompute_derived(s);
    refresh_safety(s);
    add_log(s, "SAFE", "Loaded classic 5x3 example. Available = (3, 3, 2). System is SAFE.");
}

static void fmt_vec(const int v[], int m, char *out, size_t cap) {
    size_t len = 0;
    append_fmt(out, cap, &len, "(");
    for (int j = 0; j < m; j++) {
        append_fmt(out, cap, &len, "%d%s", v[j], (j < m - 1) ? ", " : "");
    }
    append_fmt(out, cap, &len, ")");
}

static const char *evaluate_request(BankerState *s, int pid, const int req[MAX_R],
                                    char *msg, size_t cap) {
    if (pid < 0 || pid >= s->n || s->finished[pid]) {
        snprintf(msg, cap, "Invalid or already finished process P%d.", pid);
        return "ERROR";
    }

    char rstr[64], nstr[64], astr[64];
    fmt_vec(req, s->m, rstr, sizeof(rstr));
    fmt_vec(s->need[pid], s->m, nstr, sizeof(nstr));
    fmt_vec(s->available, s->m, astr, sizeof(astr));

    bool all_zero = true;
    for (int j = 0; j < s->m; j++) {
        if (req[j] < 0) {
            snprintf(msg, cap, "Request values must be non-negative.");
            return "ERROR";
        }
        if (req[j] > 0) all_zero = false;
        if (req[j] > s->need[pid][j]) {
            snprintf(msg, cap, "ERROR: P%d requested %s > Need %s (exceeds Max claim).",
                     pid, rstr, nstr);
            return "ERROR";
        }
    }
    if (all_zero) {
        snprintf(msg, cap, "Request cannot be all zeros.");
        return "ERROR";
    }

    for (int j = 0; j < s->m; j++) {
        if (req[j] > s->available[j]) {
            snprintf(msg, cap, "WAIT: P%d requested %s > Available %s. Process must wait.",
                     pid, rstr, astr);
            return "WAIT";
        }
    }

    /* Tentatively allocate */
    for (int j = 0; j < s->m; j++) {
        s->available[j] -= req[j];
        s->allocation[pid][j] += req[j];
        s->need[pid][j] -= req[j];
    }

    int safe_seq[MAX_P] = {0};
    int safe_len = 0;
    SafetyStep trace[MAX_TRACE];
    int trace_len = 0;

    if (run_safety_algorithm(s, safe_seq, &safe_len, trace, &trace_len)) {
        memcpy(s->safe_seq, safe_seq, sizeof(safe_seq));
        s->safe_len = safe_len;
        memcpy(s->trace, trace, sizeof(SafetyStep) * (size_t)trace_len);
        s->trace_count = trace_len;
        s->safe = true;
        fmt_vec(s->available, s->m, astr, sizeof(astr));
        snprintf(msg, cap, "GRANTED: P%d got %s. System stays SAFE. Available = %s.",
                 pid, rstr, astr);
        return "GRANTED";
    }

    /* Rollback */
    for (int j = 0; j < s->m; j++) {
        s->available[j] += req[j];
        s->allocation[pid][j] -= req[j];
        s->need[pid][j] += req[j];
    }
    refresh_safety(s);
    snprintf(msg, cap, "UNSAFE (ROLLED BACK): Granting %s to P%d causes deadlock risk. Request denied.",
             rstr, pid);
    return "UNSAFE";
}

static bool get_query_param(const char *query, const char *key, char *out, size_t cap) {
    size_t klen = strlen(key);
    const char *p = query;
    while (p && *p) {
        if (strncmp(p, key, klen) == 0 && p[klen] == '=') {
            const char *val = p + klen + 1;
            const char *amp = strchr(val, '&');
            size_t vlen = amp ? (size_t)(amp - val) : strlen(val);
            if (vlen >= cap) vlen = cap - 1;
            memcpy(out, val, vlen);
            out[vlen] = '\0';
            return true;
        }
        p = strchr(p, '&');
        if (p) p++;
    }
    return false;
}

static bool parse_csv_ints(const char *csv, int *out, int expected) {
    const char *p = csv;
    for (int i = 0; i < expected; i++) {
        if (!p || *p == '\0') return false;
        char *end = NULL;
        long val = strtol(p, &end, 10);
        if (end == p) return false;
        out[i] = (int)val;
        p = end;
        if (i < expected - 1) {
            if (*p != ',') return false;
            p++;
        }
    }
    return true;
}

static void append_vec(char *buf, size_t cap, size_t *len, const int v[], int m) {
    append_fmt(buf, cap, len, "[");
    for (int j = 0; j < m; j++) {
        append_fmt(buf, cap, len, "%d%s", v[j], (j < m - 1) ? "," : "");
    }
    append_fmt(buf, cap, len, "]");
}

static void append_mat(char *buf, size_t cap, size_t *len, int mat[MAX_P][MAX_R], int n, int m) {
    append_fmt(buf, cap, len, "[");
    for (int i = 0; i < n; i++) {
        append_vec(buf, cap, len, mat[i], m);
        if (i < n - 1) append_fmt(buf, cap, len, ",");
    }
    append_fmt(buf, cap, len, "]");
}

static void build_json(char *buf, size_t cap, BankerState *s,
                       const char *outcome, const char *message) {
    size_t len = 0;
    char esc[MSG_LEN * 2];

    append_fmt(buf, cap, &len, "{\"n\":%d,\"m\":%d,\"allocation\":", s->n, s->m);
    append_mat(buf, cap, &len, s->allocation, s->n, s->m);
    append_fmt(buf, cap, &len, ",\"max\":");
    append_mat(buf, cap, &len, s->max, s->n, s->m);
    append_fmt(buf, cap, &len, ",\"need\":");
    append_mat(buf, cap, &len, s->need, s->n, s->m);
    append_fmt(buf, cap, &len, ",\"available\":");
    append_vec(buf, cap, &len, s->available, s->m);
    append_fmt(buf, cap, &len, ",\"total\":");
    append_vec(buf, cap, &len, s->total, s->m);

    append_fmt(buf, cap, &len, ",\"finished\":[");
    for (int i = 0; i < s->n; i++) {
        append_fmt(buf, cap, &len, "%s%s", s->finished[i] ? "true" : "false",
                   (i < s->n - 1) ? "," : "");
    }
    append_fmt(buf, cap, &len, "],\"safe\":%s,\"safeSeq\":[", s->safe ? "true" : "false");
    for (int i = 0; i < s->safe_len; i++) {
        append_fmt(buf, cap, &len, "%d%s", s->safe_seq[i], (i < s->safe_len - 1) ? "," : "");
    }
    append_fmt(buf, cap, &len, "],\"trace\":[");
    for (int i = 0; i < s->trace_count; i++) {
        SafetyStep *t = &s->trace[i];
        append_fmt(buf, cap, &len, "{\"pid\":%d,\"pass\":%d,\"passed\":%s,\"need\":",
                   t->pid, t->pass, t->passed ? "true" : "false");
        append_vec(buf, cap, &len, t->need, s->m);
        append_fmt(buf, cap, &len, ",\"workBefore\":");
        append_vec(buf, cap, &len, t->work_before, s->m);
        append_fmt(buf, cap, &len, ",\"workAfter\":");
        append_vec(buf, cap, &len, t->work_after, s->m);
        append_fmt(buf, cap, &len, "}%s", (i < s->trace_count - 1) ? "," : "");
    }
    append_fmt(buf, cap, &len, "],\"logs\":[");
    for (int i = s->log_count - 1; i >= 0; i--) {
        json_escape(s->logs[i].message, esc, sizeof(esc));
        append_fmt(buf, cap, &len, "{\"outcome\":\"%s\",\"message\":\"%s\"}%s",
                   s->logs[i].outcome, esc, (i > 0) ? "," : "");
    }
    append_fmt(buf, cap, &len, "]");

    if (outcome && message) {
        json_escape(message, esc, sizeof(esc));
        append_fmt(buf, cap, &len, ",\"outcome\":\"%s\",\"message\":\"%s\"", outcome, esc);
    }
    append_fmt(buf, cap, &len, "}");
}

static void send_http(int fd, const char *status, const char *type,
                      const char *body, size_t body_len) {
    char header[512];
    int hlen = snprintf(header, sizeof(header),
                        "HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
                        "Cache-Control: no-store\r\nConnection: close\r\n\r\n",
                        status, type, body_len);
    if (hlen <= 0) return;
    size_t sent = 0;
    while (sent < (size_t)hlen) {
        ssize_t w = write(fd, header + sent, (size_t)hlen - sent);
        if (w <= 0) return;
        sent += (size_t)w;
    }
    sent = 0;
    while (sent < body_len) {
        ssize_t w = write(fd, body + sent, body_len - sent);
        if (w <= 0) return;
        sent += (size_t)w;
    }
}

static char *read_file_all(const char *path, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    if (sz < 0) {
        fclose(fp);
        return NULL;
    }
    rewind(fp);
    char *buf = malloc((size_t)sz + 1);
    if (!buf) {
        fclose(fp);
        return NULL;
    }
    size_t n = fread(buf, 1, (size_t)sz, fp);
    fclose(fp);
    buf[n] = '\0';
    *out_len = n;
    return buf;
}

static void handle_client(int client_fd) {
    char req[REQ_BUF_SIZE];
    ssize_t n = read(client_fd, req, sizeof(req) - 1);
    if (n <= 0) return;
    req[n] = '\0';

    char method[16] = {0};
    char full_path[2048] = {0};
    if (sscanf(req, "%15s %2047s", method, full_path) != 2) {
        send_http(client_fd, "400 Bad Request", "text/plain", "Bad Request", 11);
        return;
    }

    char path[256] = {0};
    const char *query = "";
    char *qm = strchr(full_path, '?');
    if (qm) {
        size_t plen = (size_t)(qm - full_path);
        if (plen >= sizeof(path)) plen = sizeof(path) - 1;
        memcpy(path, full_path, plen);
        path[plen] = '\0';
        query = qm + 1;
    } else {
        snprintf(path, sizeof(path), "%.255s", full_path);
    }

    if (strcmp(method, "GET") == 0 &&
        (strcmp(path, "/") == 0 || strcmp(path, "/index.html") == 0)) {
        size_t html_len = 0;
        char *html = read_file_all("index.html", &html_len);
        if (!html) html = read_file_all("/home/kotresh/Code/OSTW/index.html", &html_len);
        if (html) {
            send_http(client_fd, "200 OK", "text/html; charset=utf-8", html, html_len);
            free(html);
        } else {
            const char *err = "index.html not found.";
            send_http(client_fd, "500 Internal Server Error", "text/plain", err, strlen(err));
        }
        return;
    }

    static char json[RESP_BUF_SIZE];

    if (strcmp(method, "GET") == 0 && strcmp(path, "/api/state") == 0) {
        build_json(json, sizeof(json), &g_state, NULL, NULL);
        send_http(client_fd, "200 OK", "application/json", json, strlen(json));
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/reset") == 0) {
        load_default_state(&g_state);
        build_json(json, sizeof(json), &g_state, "SAFE",
                   "Reset to classic 5-process, 3-resource example.");
        send_http(client_fd, "200 OK", "application/json", json, strlen(json));
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/request") == 0) {
        char pid_s[32], r_s[256];
        int rvec[MAX_R] = {0};
        if (!get_query_param(query, "pid", pid_s, sizeof(pid_s)) ||
            !get_query_param(query, "r", r_s, sizeof(r_s)) ||
            !parse_csv_ints(r_s, rvec, g_state.m)) {
            build_json(json, sizeof(json), &g_state, "ERROR", "Invalid request parameters.");
            send_http(client_fd, "400 Bad Request", "application/json", json, strlen(json));
            return;
        }
        int pid = atoi(pid_s);
        char msg[MSG_LEN];
        const char *outcome = evaluate_request(&g_state, pid, rvec, msg, sizeof(msg));
        add_log(&g_state, outcome, msg);
        build_json(json, sizeof(json), &g_state, outcome, msg);
        send_http(client_fd, "200 OK", "application/json", json, strlen(json));
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/finish") == 0) {
        char pid_s[32];
        if (!get_query_param(query, "pid", pid_s, sizeof(pid_s))) {
            build_json(json, sizeof(json), &g_state, "ERROR", "Missing pid.");
            send_http(client_fd, "400 Bad Request", "application/json", json, strlen(json));
            return;
        }
        int pid = atoi(pid_s);
        if (pid < 0 || pid >= g_state.n || g_state.finished[pid]) {
            build_json(json, sizeof(json), &g_state, "ERROR", "Invalid or finished process.");
            send_http(client_fd, "400 Bad Request", "application/json", json, strlen(json));
            return;
        }
        char rel_str[64];
        fmt_vec(g_state.allocation[pid], g_state.m, rel_str, sizeof(rel_str));
        for (int j = 0; j < g_state.m; j++) {
            g_state.available[j] += g_state.allocation[pid][j];
            g_state.allocation[pid][j] = 0;
            g_state.need[pid][j] = 0;
        }
        g_state.finished[pid] = true;
        refresh_safety(&g_state);
        char msg[MSG_LEN];
        snprintf(msg, sizeof(msg), "FINISHED: P%d released %s back to Available.", pid, rel_str);
        add_log(&g_state, "SAFE", msg);
        build_json(json, sizeof(json), &g_state, "SAFE", msg);
        send_http(client_fd, "200 OK", "application/json", json, strlen(json));
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/setup") == 0) {
        char ns[16], ms[16], alloc_s[1024], max_s[1024], avail_s[128];
        if (!get_query_param(query, "n", ns, sizeof(ns)) ||
            !get_query_param(query, "m", ms, sizeof(ms)) ||
            !get_query_param(query, "alloc", alloc_s, sizeof(alloc_s)) ||
            !get_query_param(query, "max", max_s, sizeof(max_s)) ||
            !get_query_param(query, "avail", avail_s, sizeof(avail_s))) {
            build_json(json, sizeof(json), &g_state, "ERROR", "Missing custom matrix parameters.");
            send_http(client_fd, "400 Bad Request", "application/json", json, strlen(json));
            return;
        }
        int nn = atoi(ns), mm = atoi(ms);
        if (nn < 1 || nn > MAX_P || mm < 1 || mm > MAX_R) {
            build_json(json, sizeof(json), &g_state, "ERROR",
                       "Processes must be 1-10 and Resources must be 1-6.");
            send_http(client_fd, "400 Bad Request", "application/json", json, strlen(json));
            return;
        }
        int flat_alloc[MAX_P * MAX_R] = {0};
        int flat_max[MAX_P * MAX_R] = {0};
        int avail[MAX_R] = {0};
        if (!parse_csv_ints(alloc_s, flat_alloc, nn * mm) ||
            !parse_csv_ints(max_s, flat_max, nn * mm) ||
            !parse_csv_ints(avail_s, avail, mm)) {
            build_json(json, sizeof(json), &g_state, "ERROR", "Invalid matrix values.");
            send_http(client_fd, "400 Bad Request", "application/json", json, strlen(json));
            return;
        }
        for (int i = 0; i < nn; i++) {
            for (int j = 0; j < mm; j++) {
                int idx = i * mm + j;
                if (flat_alloc[idx] < 0 || flat_max[idx] < flat_alloc[idx]) {
                    build_json(json, sizeof(json), &g_state, "ERROR",
                               "Each Max value must be >= Allocation and non-negative.");
                    send_http(client_fd, "400 Bad Request", "application/json", json, strlen(json));
                    return;
                }
            }
        }
        for (int j = 0; j < mm; j++) {
            if (avail[j] < 0) {
                build_json(json, sizeof(json), &g_state, "ERROR",
                           "Available values must be non-negative.");
                send_http(client_fd, "400 Bad Request", "application/json", json, strlen(json));
                return;
            }
        }

        memset(&g_state, 0, sizeof(g_state));
        g_state.n = nn;
        g_state.m = mm;
        for (int i = 0; i < nn; i++) {
            for (int j = 0; j < mm; j++) {
                int idx = i * mm + j;
                g_state.allocation[i][j] = flat_alloc[idx];
                g_state.max[i][j] = flat_max[idx];
            }
        }
        for (int j = 0; j < mm; j++) {
            g_state.available[j] = avail[j];
        }
        recompute_derived(&g_state);
        refresh_safety(&g_state);
        const char *out = g_state.safe ? "SAFE" : "UNSAFE";
        char msg[MSG_LEN];
        snprintf(msg, sizeof(msg),
                 g_state.safe
                     ? "Custom %dx%d matrix loaded. System is in a SAFE state."
                     : "Custom %dx%d matrix loaded. System is in an UNSAFE state!",
                 nn, mm);
        add_log(&g_state, out, msg);
        build_json(json, sizeof(json), &g_state, out, msg);
        send_http(client_fd, "200 OK", "application/json", json, strlen(json));
        return;
    }

    send_http(client_fd, "404 Not Found", "text/plain", "Not Found", 9);
}

int main(int argc, char *argv[]) {
    int port = DEFAULT_PORT;
    if (argc > 1) {
        port = atoi(argv[1]);
        if (port <= 0 || port > 65535) {
            fprintf(stderr, "Invalid port: %s\n", argv[1]);
            return 1;
        }
    }

    load_default_state(&g_state);

    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) {
        perror("socket");
        return 1;
    }

    int opt = 1;
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);

    if (bind(server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(server_fd);
        return 1;
    }

    if (listen(server_fd, 32) < 0) {
        perror("listen");
        close(server_fd);
        return 1;
    }

    printf("Banker's Algorithm Visualizer (C Server) running at http://127.0.0.1:%d\n", port);
    printf("Press Ctrl+C to stop.\n");
    fflush(stdout);

    while (1) {
        int client_fd = accept(server_fd, NULL, NULL);
        if (client_fd < 0) continue;
        handle_client(client_fd);
        close(client_fd);
    }

    close(server_fd);
    return 0;
}
