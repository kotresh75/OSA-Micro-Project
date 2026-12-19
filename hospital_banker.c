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
#include <time.h>
#include <unistd.h>

#define NUM_RES 3
#define MAX_WARDS 16
#define MAX_QUEUE 32
#define MAX_LOGS 40
#define MAX_TRACE 256
#define NAME_LEN 48
#define MSG_LEN 220
#define DEFAULT_PORT 8080
#define REQ_BUF_SIZE 8192
#define RESP_BUF_SIZE 131072

typedef struct {
    int id;
    char name[NAME_LEN];
    char priority[12]; /* "CRITICAL", "HIGH", "NORMAL" */
    int allocation[NUM_RES];
    int max[NUM_RES];
    int need[NUM_RES];
    bool active;
    bool discharged;
} Ward;

typedef struct {
    int qid;
    int pid;
    int req[NUM_RES];
    char reason[16]; /* "WAIT" or "UNSAFE" */
    char detail[MSG_LEN];
} WaitEntry;

typedef struct {
    int seq;
    char timestamp[16];
    char level[16]; /* "SAFE", "GRANTED", "WAIT", "UNSAFE", "ERROR", "DISCHARGE", "ADMIT", "RESET" */
    char message[MSG_LEN];
} LogEntry;

typedef struct {
    int pid;
    int pass;
    int need[NUM_RES];
    int work_before[NUM_RES];
    int work_after[NUM_RES];
    bool passed;
} SafetyStep;

typedef struct {
    int total[NUM_RES];
    int available[NUM_RES];
    int ward_count;
    Ward wards[MAX_WARDS];

    int next_qid;
    int queue_count;
    WaitEntry queue[MAX_QUEUE];

    int log_seq;
    int log_count;
    LogEntry logs[MAX_LOGS];

    int trace_count;
    SafetyStep trace[MAX_TRACE];
    int last_safe_seq[MAX_WARDS];
    int last_safe_len;
    bool last_safe;
} HospitalState;

static HospitalState g_state;
static const char *RES_NAMES[NUM_RES] = {"ICU Beds", "Ventilators", "Doctors"};
static const char *RES_CODES[NUM_RES] = {"B", "V", "D"};

static void current_time_str(char *buf, size_t cap) {
    time_t now = time(NULL);
    struct tm tm_info;
    localtime_r(&now, &tm_info);
    strftime(buf, cap, "%H:%M:%S", &tm_info);
}

static void add_log(HospitalState *s, const char *level, const char *msg) {
    if (s->log_count == MAX_LOGS) {
        memmove(&s->logs[0], &s->logs[1], sizeof(LogEntry) * (MAX_LOGS - 1));
        s->log_count--;
    }
    LogEntry *e = &s->logs[s->log_count++];
    e->seq = ++s->log_seq;
    current_time_str(e->timestamp, sizeof(e->timestamp));
    snprintf(e->level, sizeof(e->level), "%s", level);
    snprintf(e->message, sizeof(e->message), "%s", msg);
}

static void json_escape(const char *src, char *dst, size_t cap) {
    size_t j = 0;
    for (size_t i = 0; src[i] != '\0' && j + 2 < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            dst[j++] = '\\';
            dst[j++] = (char)c;
        } else if (c == '\n') {
            dst[j++] = '\\';
            dst[j++] = 'n';
        } else if (c == '\r') {
            dst[j++] = '\\';
            dst[j++] = 'r';
        } else if (c == '\t') {
            dst[j++] = '\\';
            dst[j++] = 't';
        } else if (c >= 32) {
            dst[j++] = (char)c;
        }
    }
    dst[j] = '\0';
}

static void url_decode(const char *src, char *dst, size_t cap) {
    size_t j = 0;
    for (size_t i = 0; src[i] != '\0' && j + 1 < cap; i++) {
        if (src[i] == '+') {
            dst[j++] = ' ';
        } else if (src[i] == '%' && isxdigit((unsigned char)src[i + 1]) &&
                   isxdigit((unsigned char)src[i + 2])) {
            char hex[3] = {src[i + 1], src[i + 2], '\0'};
            dst[j++] = (char)strtol(hex, NULL, 16);
            i += 2;
        } else {
            dst[j++] = src[i];
        }
    }
    dst[j] = '\0';
}

static bool get_query_param(const char *query, const char *key, char *out, size_t cap) {
    size_t klen = strlen(key);
    const char *p = query;
    while (p && *p) {
        if (strncmp(p, key, klen) == 0 && p[klen] == '=') {
            const char *val = p + klen + 1;
            const char *amp = strchr(val, '&');
            size_t vlen = amp ? (size_t)(amp - val) : strlen(val);
            char raw[256];
            if (vlen >= sizeof(raw)) {
                vlen = sizeof(raw) - 1;
            }
            memcpy(raw, val, vlen);
            raw[vlen] = '\0';
            url_decode(raw, out, cap);
            return true;
        }
        p = strchr(p, '&');
        if (p) {
            p++;
        }
    }
    return false;
}

static bool get_query_int(const char *query, const char *key, int *out) {
    char buf[64];
    if (!get_query_param(query, key, buf, sizeof(buf))) {
        return false;
    }
    char *end = NULL;
    long val = strtol(buf, &end, 10);
    if (end == buf || *end != '\0') {
        return false;
    }
    *out = (int)val;
    return true;
}

/*
 * Banker's Safety Algorithm with step-by-step trace recording.
 * Only active (non-discharged) wards participate.
 */
static bool run_safety_check(const HospitalState *s, int safe_seq[MAX_WARDS],
                             int *safe_len, SafetyStep trace[MAX_TRACE], int *trace_len) {
    int work[NUM_RES];
    bool finish[MAX_WARDS];
    int active_count = 0;

    for (int j = 0; j < NUM_RES; j++) {
        work[j] = s->available[j];
    }

    for (int i = 0; i < s->ward_count; i++) {
        if (s->wards[i].active) {
            finish[i] = false;
            active_count++;
        } else {
            finish[i] = true;
        }
    }

    int count = 0;
    int tlen = 0;
    int pass = 0;

    while (count < active_count) {
        bool found = false;
        pass++;

        for (int i = 0; i < s->ward_count; i++) {
            if (finish[i]) {
                continue;
            }

            bool can_run = true;
            for (int j = 0; j < NUM_RES; j++) {
                if (s->wards[i].need[j] > work[j]) {
                    can_run = false;
                    break;
                }
            }

            int wb[NUM_RES];
            memcpy(wb, work, sizeof(work));

            if (can_run) {
                for (int j = 0; j < NUM_RES; j++) {
                    work[j] += s->wards[i].allocation[j];
                }
                finish[i] = true;
                safe_seq[count++] = i;
                found = true;
            }

            if (trace && tlen < MAX_TRACE) {
                SafetyStep *st = &trace[tlen++];
                st->pid = i;
                st->pass = pass;
                memcpy(st->need, s->wards[i].need, sizeof(st->need));
                memcpy(st->work_before, wb, sizeof(wb));
                memcpy(st->work_after, work, sizeof(work));
                st->passed = can_run;
            }
        }

        if (!found) {
            *safe_len = count;
            if (trace_len) {
                *trace_len = tlen;
            }
            return false;
        }
    }

    *safe_len = count;
    if (trace_len) {
        *trace_len = tlen;
    }
    return true;
}

static void refresh_safety_snapshot(HospitalState *s) {
    s->last_safe = run_safety_check(s, s->last_safe_seq, &s->last_safe_len,
                                    s->trace, &s->trace_count);
}

static void enqueue_request(HospitalState *s, int pid, const int req[NUM_RES],
                            const char *reason, const char *detail) {
    if (s->queue_count >= MAX_QUEUE) {
        return;
    }
    /* Avoid duplicating an identical queued request for the same ward */
    for (int i = 0; i < s->queue_count; i++) {
        if (s->queue[i].pid == pid &&
            s->queue[i].req[0] == req[0] &&
            s->queue[i].req[1] == req[1] &&
            s->queue[i].req[2] == req[2]) {
            snprintf(s->queue[i].reason, sizeof(s->queue[i].reason), "%s", reason);
            snprintf(s->queue[i].detail, sizeof(s->queue[i].detail), "%s", detail);
            return;
        }
    }
    WaitEntry *w = &s->queue[s->queue_count++];
    w->qid = ++s->next_qid;
    w->pid = pid;
    memcpy(w->req, req, sizeof(w->req));
    snprintf(w->reason, sizeof(w->reason), "%s", reason);
    snprintf(w->detail, sizeof(w->detail), "%s", detail);
}

static void init_hospital(HospitalState *s) {
    memset(s, 0, sizeof(*s));
    s->total[0] = 10; /* ICU Beds */
    s->total[1] = 5;  /* Ventilators */
    s->total[2] = 7;  /* Doctors */

    const struct {
        const char *name;
        const char *priority;
        int alloc[NUM_RES];
        int max[NUM_RES];
    } seeds[5] = {
        {"ER-Trauma Team", "CRITICAL", {0, 1, 0}, {7, 5, 3}},
        {"ICU-Cardiac Care", "CRITICAL", {2, 0, 0}, {3, 2, 2}},
        {"Post-Op Surgery Ward", "HIGH", {3, 0, 2}, {9, 0, 2}},
        {"Acute Resp. Unit", "HIGH", {2, 1, 1}, {2, 2, 2}},
        {"Pediatric Critical Care", "NORMAL", {0, 0, 2}, {4, 3, 3}},
    };

    int used[NUM_RES] = {0, 0, 0};
    s->ward_count = 5;
    for (int i = 0; i < 5; i++) {
        Ward *w = &s->wards[i];
        w->id = i;
        snprintf(w->name, sizeof(w->name), "%s", seeds[i].name);
        snprintf(w->priority, sizeof(w->priority), "%s", seeds[i].priority);
        w->active = true;
        w->discharged = false;
        for (int j = 0; j < NUM_RES; j++) {
            w->allocation[j] = seeds[i].alloc[j];
            w->max[j] = seeds[i].max[j];
            w->need[j] = w->max[j] - w->allocation[j];
            used[j] += w->allocation[j];
        }
    }

    for (int j = 0; j < NUM_RES; j++) {
        s->available[j] = s->total[j] - used[j];
    }

    refresh_safety_snapshot(s);
    add_log(s, "SAFE",
            "Hospital initialized (10 ICU Beds, 5 Ventilators, 7 Doctors). System is SAFE.");
}

/*
 * Banker's Resource-Request Algorithm:
 * Returns outcome code: "GRANTED", "WAIT", "UNSAFE", or "ERROR".
 */
static const char *evaluate_request(HospitalState *s, int pid, const int req[NUM_RES],
                                    bool add_to_queue_on_block, char *msg_out, size_t msg_cap) {
    if (pid < 0 || pid >= s->ward_count || !s->wards[pid].active) {
        snprintf(msg_out, msg_cap, "Invalid or discharged ward ID P%d.", pid);
        return "ERROR";
    }

    Ward *w = &s->wards[pid];
    for (int j = 0; j < NUM_RES; j++) {
        if (req[j] < 0) {
            snprintf(msg_out, msg_cap, "Resource request values must be non-negative.");
            return "ERROR";
        }
        if (req[j] > w->need[j]) {
            snprintf(msg_out, msg_cap,
                     "REJECTED: P%d (%s) requested (%d,%d,%d), exceeding remaining Need (%d,%d,%d).",
                     pid, w->name, req[0], req[1], req[2],
                     w->need[0], w->need[1], w->need[2]);
            return "ERROR";
        }
    }

    if (req[0] == 0 && req[1] == 0 && req[2] == 0) {
        snprintf(msg_out, msg_cap, "Request cannot be all zeros (0,0,0).");
        return "ERROR";
    }

    for (int j = 0; j < NUM_RES; j++) {
        if (req[j] > s->available[j]) {
            snprintf(msg_out, msg_cap,
                     "WAIT: Not enough %s free for P%d (%s). Need (%d,%d,%d), Available (%d,%d,%d). Added to Waiting Queue.",
                     RES_NAMES[j], pid, w->name,
                     req[0], req[1], req[2],
                     s->available[0], s->available[1], s->available[2]);
            if (add_to_queue_on_block) {
                enqueue_request(s, pid, req, "WAIT", "Insufficient free resources");
            }
            return "WAIT";
        }
    }

    /* Tentatively allocate */
    for (int j = 0; j < NUM_RES; j++) {
        s->available[j] -= req[j];
        w->allocation[j] += req[j];
        w->need[j] -= req[j];
    }

    int safe_seq[MAX_WARDS] = {0};
    int safe_len = 0;
    SafetyStep trace[MAX_TRACE];
    int trace_len = 0;

    if (run_safety_check(s, safe_seq, &safe_len, trace, &trace_len)) {
        memcpy(s->last_safe_seq, safe_seq, sizeof(safe_seq));
        s->last_safe_len = safe_len;
        memcpy(s->trace, trace, sizeof(SafetyStep) * (size_t)trace_len);
        s->trace_count = trace_len;
        s->last_safe = true;

        snprintf(msg_out, msg_cap,
                 "GRANTED: P%d (%s) received (%d,%d,%d). Hospital remains SAFE (Available: %d,%d,%d).",
                 pid, w->name, req[0], req[1], req[2],
                 s->available[0], s->available[1], s->available[2]);
        return "GRANTED";
    }

    /* Rollback tentative allocation because state would be UNSAFE */
    for (int j = 0; j < NUM_RES; j++) {
        s->available[j] += req[j];
        w->allocation[j] -= req[j];
        w->need[j] += req[j];
    }
    refresh_safety_snapshot(s);

    snprintf(msg_out, msg_cap,
             "DENIED & ROLLED BACK: Granting (%d,%d,%d) to P%d (%s) leads to an UNSAFE/deadlock-risk state. Queued until safe.",
             req[0], req[1], req[2], pid, w->name);
    if (add_to_queue_on_block) {
        enqueue_request(s, pid, req, "UNSAFE", "Would leave hospital in unsafe state");
    }
    return "UNSAFE";
}

/*
 * Re-evaluates Waiting Queue after resources are freed (or manually triggered).
 */
static int retry_waiting_queue(HospitalState *s) {
    int granted_count = 0;
    bool progress = true;

    while (progress) {
        progress = false;
        for (int i = 0; i < s->queue_count; i++) {
            WaitEntry item = s->queue[i];
            if (item.pid < 0 || item.pid >= s->ward_count || !s->wards[item.pid].active) {
                /* Remove stale entry */
                memmove(&s->queue[i], &s->queue[i + 1],
                        sizeof(WaitEntry) * (size_t)(s->queue_count - i - 1));
                s->queue_count--;
                progress = true;
                break;
            }

            char msg[MSG_LEN];
            const char *res = evaluate_request(s, item.pid, item.req, false, msg, sizeof(msg));
            if (strcmp(res, "GRANTED") == 0) {
                char log_msg[MSG_LEN + 32];
                snprintf(log_msg, sizeof(log_msg), "[AUTO-GRANT FROM QUEUE] %s", msg);
                add_log(s, "GRANTED", log_msg);
                memmove(&s->queue[i], &s->queue[i + 1],
                        sizeof(WaitEntry) * (size_t)(s->queue_count - i - 1));
                s->queue_count--;
                granted_count++;
                progress = true;
                break;
            } else if (strcmp(res, "ERROR") == 0) {
                add_log(s, "ERROR", msg);
                memmove(&s->queue[i], &s->queue[i + 1],
                        sizeof(WaitEntry) * (size_t)(s->queue_count - i - 1));
                s->queue_count--;
                progress = true;
                break;
            }
        }
    }
    return granted_count;
}

static void append_fmt(char *buf, size_t cap, size_t *len, const char *fmt, ...) {
    if (*len >= cap) {
        return;
    }
    va_list args;
    va_start(args, fmt);
    int n = vsnprintf(buf + *len, cap - *len, fmt, args);
    va_end(args);
    if (n > 0) {
        *len += ((size_t)n < cap - *len) ? (size_t)n : (cap - *len - 1);
    }
}

static void build_state_json(char *buf, size_t cap, const HospitalState *s,
                             const char *outcome, const char *message) {
    size_t len = 0;
    char esc[MSG_LEN * 2];

    append_fmt(buf, cap, &len, "{");
    append_fmt(buf, cap, &len, "\"resources\":[");
    for (int j = 0; j < NUM_RES; j++) {
        append_fmt(buf, cap, &len,
                   "{\"code\":\"%s\",\"name\":\"%s\",\"total\":%d,\"available\":%d,\"allocated\":%d}%s",
                   RES_CODES[j], RES_NAMES[j],
                   s->total[j], s->available[j], s->total[j] - s->available[j],
                   (j < NUM_RES - 1) ? "," : "");
    }
    append_fmt(buf, cap, &len, "],");

    append_fmt(buf, cap, &len, "\"safe\":%s,\"safeSeq\":[", s->last_safe ? "true" : "false");
    for (int i = 0; i < s->last_safe_len; i++) {
        append_fmt(buf, cap, &len, "%d%s", s->last_safe_seq[i],
                   (i < s->last_safe_len - 1) ? "," : "");
    }
    append_fmt(buf, cap, &len, "],");

    append_fmt(buf, cap, &len, "\"wards\":[");
    for (int i = 0; i < s->ward_count; i++) {
        const Ward *w = &s->wards[i];
        json_escape(w->name, esc, sizeof(esc));
        append_fmt(buf, cap, &len,
                   "{\"id\":%d,\"name\":\"%s\",\"priority\":\"%s\","
                   "\"allocation\":[%d,%d,%d],\"max\":[%d,%d,%d],\"need\":[%d,%d,%d],"
                   "\"active\":%s,\"discharged\":%s}%s",
                   w->id, esc, w->priority,
                   w->allocation[0], w->allocation[1], w->allocation[2],
                   w->max[0], w->max[1], w->max[2],
                   w->need[0], w->need[1], w->need[2],
                   w->active ? "true" : "false",
                   w->discharged ? "true" : "false",
                   (i < s->ward_count - 1) ? "," : "");
    }
    append_fmt(buf, cap, &len, "],");

    append_fmt(buf, cap, &len, "\"queue\":[");
    for (int i = 0; i < s->queue_count; i++) {
        const WaitEntry *q = &s->queue[i];
        json_escape(q->detail, esc, sizeof(esc));
        append_fmt(buf, cap, &len,
                   "{\"qid\":%d,\"pid\":%d,\"req\":[%d,%d,%d],\"reason\":\"%s\",\"detail\":\"%s\"}%s",
                   q->qid, q->pid, q->req[0], q->req[1], q->req[2],
                   q->reason, esc,
                   (i < s->queue_count - 1) ? "," : "");
    }
    append_fmt(buf, cap, &len, "],");

    append_fmt(buf, cap, &len, "\"trace\":[");
    for (int i = 0; i < s->trace_count; i++) {
        const SafetyStep *t = &s->trace[i];
        append_fmt(buf, cap, &len,
                   "{\"pid\":%d,\"pass\":%d,\"need\":[%d,%d,%d],"
                   "\"workBefore\":[%d,%d,%d],\"workAfter\":[%d,%d,%d],\"passed\":%s}%s",
                   t->pid, t->pass,
                   t->need[0], t->need[1], t->need[2],
                   t->work_before[0], t->work_before[1], t->work_before[2],
                   t->work_after[0], t->work_after[1], t->work_after[2],
                   t->passed ? "true" : "false",
                   (i < s->trace_count - 1) ? "," : "");
    }
    append_fmt(buf, cap, &len, "],");

    append_fmt(buf, cap, &len, "\"logs\":[");
    for (int i = s->log_count - 1; i >= 0; i--) {
        const LogEntry *l = &s->logs[i];
        json_escape(l->message, esc, sizeof(esc));
        append_fmt(buf, cap, &len,
                   "{\"seq\":%d,\"time\":\"%s\",\"level\":\"%s\",\"message\":\"%s\"}%s",
                   l->seq, l->timestamp, l->level, esc,
                   (i > 0) ? "," : "");
    }
    append_fmt(buf, cap, &len, "]");

    if (outcome && message) {
        json_escape(message, esc, sizeof(esc));
        append_fmt(buf, cap, &len, ",\"outcome\":\"%s\",\"message\":\"%s\"", outcome, esc);
    }

    append_fmt(buf, cap, &len, "}");
}

static void send_http_response(int client_fd, const char *status,
                               const char *content_type, const char *body, size_t body_len) {
    char header[512];
    int hlen = snprintf(header, sizeof(header),
                        "HTTP/1.1 %s\r\n"
                        "Content-Type: %s\r\n"
                        "Content-Length: %zu\r\n"
                        "Cache-Control: no-store\r\n"
                        "Connection: close\r\n\r\n",
                        status, content_type, body_len);
    if (hlen > 0) {
        size_t sent = 0;
        while (sent < (size_t)hlen) {
            ssize_t w = write(client_fd, header + sent, (size_t)hlen - sent);
            if (w <= 0) return;
            sent += (size_t)w;
        }
        sent = 0;
        while (sent < body_len) {
            ssize_t w = write(client_fd, body + sent, body_len - sent);
            if (w <= 0) return;
            sent += (size_t)w;
        }
    }
}

static char *read_file_all(const char *path, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        return NULL;
    }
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
    if (n <= 0) {
        return;
    }
    req[n] = '\0';

    char method[16] = {0};
    char full_path[1024] = {0};
    if (sscanf(req, "%15s %1023s", method, full_path) != 2) {
        send_http_response(client_fd, "400 Bad Request", "text/plain", "Bad Request", 11);
        return;
    }

    char path[512] = {0};
    const char *query = "";
    char *qmark = strchr(full_path, '?');
    if (qmark) {
        size_t plen = (size_t)(qmark - full_path);
        if (plen >= sizeof(path)) plen = sizeof(path) - 1;
        memcpy(path, full_path, plen);
        path[plen] = '\0';
        query = qmark + 1;
    } else {
        snprintf(path, sizeof(path), "%.511s", full_path);
    }

    if (strcmp(method, "GET") == 0 &&
        (strcmp(path, "/") == 0 || strcmp(path, "/index.html") == 0)) {
        size_t html_len = 0;
        char *html = read_file_all("hospital_ui.html", &html_len);
        if (!html) {
            html = read_file_all("/home/kotresh/Code/OSTW/hospital_ui.html", &html_len);
        }
        if (html) {
            send_http_response(client_fd, "200 OK", "text/html; charset=utf-8", html, html_len);
            free(html);
        } else {
            const char *err = "hospital_ui.html not found next to server binary.";
            send_http_response(client_fd, "500 Internal Server Error", "text/plain",
                               err, strlen(err));
        }
        return;
    }

    static char json[RESP_BUF_SIZE];

    if (strcmp(method, "GET") == 0 && strcmp(path, "/api/state") == 0) {
        build_state_json(json, sizeof(json), &g_state, NULL, NULL);
        send_http_response(client_fd, "200 OK", "application/json", json, strlen(json));
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/reset") == 0) {
        init_hospital(&g_state);
        build_state_json(json, sizeof(json), &g_state, "SAFE",
                         "Hospital reset to initial state (10 Beds, 5 Ventilators, 7 Doctors).");
        send_http_response(client_fd, "200 OK", "application/json", json, strlen(json));
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/request") == 0) {
        int pid = -1, b = 0, v = 0, d = 0;
        if (!get_query_int(query, "pid", &pid) ||
            !get_query_int(query, "b", &b) ||
            !get_query_int(query, "v", &v) ||
            !get_query_int(query, "d", &d)) {
            build_state_json(json, sizeof(json), &g_state, "ERROR",
                             "Missing or invalid parameters (pid, b, v, d).");
            send_http_response(client_fd, "400 Bad Request", "application/json", json, strlen(json));
            return;
        }
        int rvec[NUM_RES] = {b, v, d};
        char msg[MSG_LEN];
        const char *outcome = evaluate_request(&g_state, pid, rvec, true, msg, sizeof(msg));
        add_log(&g_state, outcome, msg);
        build_state_json(json, sizeof(json), &g_state, outcome, msg);
        send_http_response(client_fd, "200 OK", "application/json", json, strlen(json));
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/discharge") == 0) {
        int pid = -1;
        if (!get_query_int(query, "pid", &pid) || pid < 0 ||
            pid >= g_state.ward_count || !g_state.wards[pid].active) {
            build_state_json(json, sizeof(json), &g_state, "ERROR",
                             "Invalid or already discharged ward.");
            send_http_response(client_fd, "400 Bad Request", "application/json", json, strlen(json));
            return;
        }

        Ward *w = &g_state.wards[pid];
        int rel[NUM_RES];
        for (int j = 0; j < NUM_RES; j++) {
            rel[j] = w->allocation[j];
            g_state.available[j] += rel[j];
            w->allocation[j] = 0;
            w->need[j] = 0;
        }
        w->active = false;
        w->discharged = true;

        /* Remove any queued requests for this ward */
        for (int i = 0; i < g_state.queue_count;) {
            if (g_state.queue[i].pid == pid) {
                memmove(&g_state.queue[i], &g_state.queue[i + 1],
                        sizeof(WaitEntry) * (size_t)(g_state.queue_count - i - 1));
                g_state.queue_count--;
            } else {
                i++;
            }
        }

        refresh_safety_snapshot(&g_state);
        char msg[MSG_LEN];
        snprintf(msg, sizeof(msg),
                 "DISCHARGED: P%d (%s) completed care and released (%d,%d,%d).",
                 pid, w->name, rel[0], rel[1], rel[2]);
        add_log(&g_state, "DISCHARGE", msg);

        int auto_granted = retry_waiting_queue(&g_state);
        if (auto_granted > 0) {
            char extra[MSG_LEN + 64];
            snprintf(extra, sizeof(extra),
                     "%s Auto-granted %d queued request(s) safely!", msg, auto_granted);
            build_state_json(json, sizeof(json), &g_state, "DISCHARGE", extra);
        } else {
            build_state_json(json, sizeof(json), &g_state, "DISCHARGE", msg);
        }
        send_http_response(client_fd, "200 OK", "application/json", json, strlen(json));
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/admit") == 0) {
        if (g_state.ward_count >= MAX_WARDS) {
            build_state_json(json, sizeof(json), &g_state, "ERROR",
                             "Maximum ward capacity reached (16 wards).");
            send_http_response(client_fd, "400 Bad Request", "application/json", json, strlen(json));
            return;
        }

        char name[NAME_LEN] = {0};
        char priority[12] = "NORMAL";
        int mb = 0, mv = 0, md = 0;

        if (!get_query_param(query, "name", name, sizeof(name)) || name[0] == '\0' ||
            !get_query_int(query, "b", &mb) ||
            !get_query_int(query, "v", &mv) ||
            !get_query_int(query, "d", &md)) {
            build_state_json(json, sizeof(json), &g_state, "ERROR",
                             "Provide ward name and Max claims (b, v, d).");
            send_http_response(client_fd, "400 Bad Request", "application/json", json, strlen(json));
            return;
        }

        get_query_param(query, "priority", priority, sizeof(priority));
        if (strcmp(priority, "CRITICAL") != 0 && strcmp(priority, "HIGH") != 0) {
            snprintf(priority, sizeof(priority), "NORMAL");
        }

        if (mb < 0 || mv < 0 || md < 0 || (mb == 0 && mv == 0 && md == 0)) {
            build_state_json(json, sizeof(json), &g_state, "ERROR",
                             "Max claim values must be non-negative and not all zero.");
            send_http_response(client_fd, "400 Bad Request", "application/json", json, strlen(json));
            return;
        }

        if (mb > g_state.total[0] || mv > g_state.total[1] || md > g_state.total[2]) {
            char err[MSG_LEN];
            snprintf(err, sizeof(err),
                     "REJECTED: Max claim (%d,%d,%d) exceeds hospital total capacity (%d,%d,%d).",
                     mb, mv, md, g_state.total[0], g_state.total[1], g_state.total[2]);
            add_log(&g_state, "ERROR", err);
            build_state_json(json, sizeof(json), &g_state, "ERROR", err);
            send_http_response(client_fd, "200 OK", "application/json", json, strlen(json));
            return;
        }

        int id = g_state.ward_count++;
        Ward *w = &g_state.wards[id];
        memset(w, 0, sizeof(*w));
        w->id = id;
        snprintf(w->name, sizeof(w->name), "%s", name);
        snprintf(w->priority, sizeof(w->priority), "%s", priority);
        w->max[0] = w->need[0] = mb;
        w->max[1] = w->need[1] = mv;
        w->max[2] = w->need[2] = md;
        w->active = true;
        w->discharged = false;

        refresh_safety_snapshot(&g_state);
        char msg[MSG_LEN];
        snprintf(msg, sizeof(msg),
                 "ADMITTED: P%d (%s) [%s] with Max Claim (%d,%d,%d). Allocation starts at (0,0,0).",
                 id, w->name, w->priority, mb, mv, md);
        add_log(&g_state, "ADMIT", msg);
        build_state_json(json, sizeof(json), &g_state, "ADMIT", msg);
        send_http_response(client_fd, "200 OK", "application/json", json, strlen(json));
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/retry-queue") == 0) {
        int granted = retry_waiting_queue(&g_state);
        char msg[MSG_LEN];
        if (granted > 0) {
            snprintf(msg, sizeof(msg), "Retry complete: granted %d queued request(s) safely.", granted);
        } else {
            snprintf(msg, sizeof(msg), "Retry complete: no queued requests could be safely granted yet.");
        }
        build_state_json(json, sizeof(json), &g_state, granted > 0 ? "GRANTED" : "WAIT", msg);
        send_http_response(client_fd, "200 OK", "application/json", json, strlen(json));
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/api/queue-remove") == 0) {
        int qid = -1;
        if (!get_query_int(query, "qid", &qid)) {
            build_state_json(json, sizeof(json), &g_state, "ERROR", "Missing qid.");
            send_http_response(client_fd, "400 Bad Request", "application/json", json, strlen(json));
            return;
        }
        for (int i = 0; i < g_state.queue_count; i++) {
            if (g_state.queue[i].qid == qid) {
                char msg[MSG_LEN];
                snprintf(msg, sizeof(msg), "Cancelled queued request #%d for P%d (%d,%d,%d).",
                         qid, g_state.queue[i].pid,
                         g_state.queue[i].req[0], g_state.queue[i].req[1], g_state.queue[i].req[2]);
                memmove(&g_state.queue[i], &g_state.queue[i + 1],
                        sizeof(WaitEntry) * (size_t)(g_state.queue_count - i - 1));
                g_state.queue_count--;
                add_log(&g_state, "WAIT", msg);
                build_state_json(json, sizeof(json), &g_state, "WAIT", msg);
                send_http_response(client_fd, "200 OK", "application/json", json, strlen(json));
                return;
            }
        }
        build_state_json(json, sizeof(json), &g_state, "ERROR", "Queued entry not found.");
        send_http_response(client_fd, "404 Not Found", "application/json", json, strlen(json));
        return;
    }

    send_http_response(client_fd, "404 Not Found", "text/plain", "Not Found", 9);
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

    init_hospital(&g_state);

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

    printf("==============================================================\n");
    printf("  MedSafe — Hospital ICU Banker's Algorithm (C Web Server)\n");
    printf("  Open: http://127.0.0.1:%d\n", port);
    printf("  Press Ctrl+C to stop.\n");
    printf("==============================================================\n");
    fflush(stdout);

    while (1) {
        int client_fd = accept(server_fd, NULL, NULL);
        if (client_fd < 0) {
            continue;
        }
        handle_client(client_fd);
        close(client_fd);
    }

    close(server_fd);
    return 0;
}
