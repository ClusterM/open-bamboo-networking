// force_ftps in libBambuSource: the file browser (Bambu_StartStreamEx
// CTRL) must never dial :6000, and the CTRL channel must answer requests
// without a :6000 session. On A1 / P1 the :6000 port is the MJPEG camera
// service, where a CTRL login gets no reply (#176).
//
// Loads the built library with dlopen and drives it like Studio's
// PrinterFileSystem. A plain TCP listener stands in for :6000 and counts
// connections. POSIX only.

#include <arpa/inet.h>
#include <dlfcn.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>

namespace {

typedef void* Bambu_Tunnel;
struct Bambu_Sample {
    int                  itrack;
    int                  size;
    int                  flags;
    unsigned char const* buffer;
    unsigned long long   decode_time;
};
constexpr int kSuccess    = 0;
constexpr int kWouldBlock = 2;
constexpr int kCtrlType   = 0x3001;

using CreateFn        = int (*)(Bambu_Tunnel*, char const*);
using TunnelFn        = int (*)(Bambu_Tunnel);
using StartStreamFn   = int (*)(Bambu_Tunnel, bool);
using StartStreamExFn = int (*)(Bambu_Tunnel, int);
using SendMessageFn   = int (*)(Bambu_Tunnel, int, char const*, int);
using ReadSampleFn    = int (*)(Bambu_Tunnel, Bambu_Sample*);
using VoidTunnelFn    = void (*)(Bambu_Tunnel);

struct Lib {
    CreateFn        create;
    TunnelFn        open;
    StartStreamFn   start_stream;
    StartStreamExFn start_stream_ex;
    SendMessageFn   send_message;
    ReadSampleFn    read_sample;
    VoidTunnelFn    close;
    VoidTunnelFn    destroy;
};

int g_failures = 0;

#define CHECK(cond)                                                        \
    do {                                                                   \
        if (!(cond)) {                                                     \
            std::fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__,    \
                         __LINE__, #cond);                                 \
            ++g_failures;                                                  \
        }                                                                  \
    } while (0)

// Accepts connections on 127.0.0.1:<ephemeral>, counts and closes them.
struct CountingListener {
    int               fd = -1;
    int               port = 0;
    std::atomic<int>  accepted{0};
    std::atomic<bool> stop{false};
    std::thread       th;

    bool start()
    {
        fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return false;
        int one = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in a{};
        a.sin_family      = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) return false;
        if (::listen(fd, 8) != 0) return false;
        socklen_t len = sizeof(a);
        ::getsockname(fd, reinterpret_cast<sockaddr*>(&a), &len);
        port = ntohs(a.sin_port);
        th = std::thread([this] {
            while (!stop.load()) {
                // poll, not SO_RCVTIMEO: macOS ignores that on accept().
                pollfd p{fd, POLLIN, 0};
                if (::poll(&p, 1, 100) <= 0) continue;
                int c = ::accept(fd, nullptr, nullptr);
                if (c < 0) continue;
                accepted.fetch_add(1);
                ::close(c);
            }
        });
        return true;
    }
    ~CountingListener()
    {
        stop.store(true);
        if (th.joinable()) th.join();
        if (fd >= 0) ::close(fd);
    }
};

// Polls ReadSample until one CTRL reply arrives or the timeout runs out.
std::string read_reply(const Lib& lib, Bambu_Tunnel t, int timeout_ms)
{
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        Bambu_Sample s{};
        const int rc = lib.read_sample(t, &s);
        if (rc == kSuccess)
            return std::string(reinterpret_cast<const char*>(s.buffer),
                               static_cast<std::size_t>(s.size));
        if (rc != kWouldBlock) return {};
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return {};
}

bool contains(const std::string& s, const char* needle)
{
    return s.find(needle) != std::string::npos;
}

std::string local_url(int port)
{
    // Legacy MJPEG shape Studio hands the file browser on A1 / P1.
    return "bambu:///local/127.0.0.1.?port=" + std::to_string(port) +
           "&user=bblp&passwd=00000000";
}

void test_file_browser_never_dials_6000(const Lib& lib)
{
    CountingListener l;
    CHECK(l.start());
    const std::string url = local_url(l.port);

    Bambu_Tunnel t = nullptr;
    CHECK(lib.create(&t, url.c_str()) == kSuccess);
    CHECK(lib.open(t) == kSuccess);
    CHECK(lib.start_stream_ex(t, kCtrlType) == kSuccess);

    // A command the FTPS bridge does not serve gets an answer at once.
    const std::string other = "{\"cmdtype\":4660,\"sequence\":7,\"req\":{}}";
    CHECK(lib.send_message(t, kCtrlType, other.data(),
                           static_cast<int>(other.size())) == kSuccess);
    const std::string r1 = read_reply(lib, t, 3000);
    CHECK(contains(r1, "\"sequence\":7"));
    CHECK(contains(r1, "\"result\":18"));

    // A file-browser command goes to FTPS; nothing answers on
    // 127.0.0.1:990 here, so the reply is "storage unavailable".
    const std::string list =
        "{\"cmdtype\":1,\"sequence\":8,\"req\":{\"type\":\"model\",\"storage\":\"sdcard\"}}";
    CHECK(lib.send_message(t, kCtrlType, list.data(),
                           static_cast<int>(list.size())) == kSuccess);
    const std::string r2 = read_reply(lib, t, 15000);
    CHECK(contains(r2, "\"sequence\":8"));
    CHECK(contains(r2, "\"result\":17"));

    lib.close(t);
    lib.destroy(t);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    CHECK(l.accepted.load() == 0);
}

void test_video_still_dials_6000(const Lib& lib)
{
    CountingListener l;
    CHECK(l.start());
    const std::string url = local_url(l.port);

    Bambu_Tunnel t = nullptr;
    CHECK(lib.create(&t, url.c_str()) == kSuccess);
    // Open defers the dial; the video asks for it in StartStream.
    CHECK(lib.open(t) == kSuccess);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    CHECK(l.accepted.load() == 0);
    // The listener speaks no TLS, so the stream fails, but it was dialled.
    CHECK(lib.start_stream(t, true) != kSuccess);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    CHECK(l.accepted.load() == 1);
    lib.close(t);
    lib.destroy(t);
}

template <typename F>
F sym(void* h, const char* name)
{
    void* p = ::dlsym(h, name);
    if (!p) {
        std::fprintf(stderr, "missing symbol %s\n", name);
        std::exit(1);
    }
    return reinterpret_cast<F>(p);
}

} // namespace

int main(int argc, char** argv)
{
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <libBambuSource.so>\n", argv[0]);
        return 2;
    }
    ::setenv("OBN_FORCE_FTPS", "1", 1);
    // No CA or serial for 127.0.0.1; the FTPS connect fails either way.
    ::setenv("OBN_SKIP_TLS_VERIFY", "1", 1);

    void* h = ::dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!h) {
        std::fprintf(stderr, "dlopen: %s\n", ::dlerror());
        return 1;
    }
    Lib lib{
        sym<CreateFn>(h, "Bambu_Create"),
        sym<TunnelFn>(h, "Bambu_Open"),
        sym<StartStreamFn>(h, "Bambu_StartStream"),
        sym<StartStreamExFn>(h, "Bambu_StartStreamEx"),
        sym<SendMessageFn>(h, "Bambu_SendMessage"),
        sym<ReadSampleFn>(h, "Bambu_ReadSample"),
        sym<VoidTunnelFn>(h, "Bambu_Close"),
        sym<VoidTunnelFn>(h, "Bambu_Destroy"),
    };

    test_file_browser_never_dials_6000(lib);
    test_video_still_dials_6000(lib);

    if (g_failures == 0) std::printf("bambusource_ftps_test: OK\n");
    return g_failures == 0 ? 0 : 1;
}
