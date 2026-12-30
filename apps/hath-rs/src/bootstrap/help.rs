//! --help 打印的那一页：每个选项叫什么、做什么。

pub(crate) const HELP: &str = "\
Usage: hath-rs [--option=value]...

  --config=FILE              Read options from the TOML file FILE first, written
                             there without the leading --, as in port = 4443,
                             enable-h3 = true or cache-dir = \"/srv/hath/cache\".
                             Options on the command line take precedence. The
                             --limit options in FILE can be changed while the
                             client runs, see below

Directories:
  --data-dir=DIR             Holds client_login (default: data)
  --cache-dir=DIR            Holds the cached files (default: cache)
  --temp-dir=DIR             Holds files while they are being fetched (default: tmp)
  --download-dir=DIR         Holds downloaded galleries (default: download)
  --log-dir=DIR              Holds log_out and log_err (default: log)

Logging:
  --disable-logging          Keep only warnings and errors in the log files,
                             that is, write log_err but not log_out
  --quiet[=N], -q            Show less on the console: warnings and errors only;
                             with N=2 or -qq errors only, with N=3 or -qqq nothing

Network:
  --port=PORT                Listen on this port instead of the one set on the
                             H@H settings page (for port forwarding to another port)
  --host=ADDRESS             Listen on this IPv4 address only, and make outgoing
                             connections from it (default: any address)
  --interface=NAME           Linux only: use this network interface and no
                             other. Connections are accepted on it and leave
                             through it whatever route the system would pick,
                             so that several clients on one machine can each
                             have a line of their own, even on the same port.
                             The interface needs a route of its own to where
                             the packets go, and reverse path filtering on it
                             must not be strict (rp_filter 0 or 2, not 1). The
                             client does not start when the interface cannot
                             be used
  --max-connections=N        Limit on simultaneous incoming connections
  --disable-ip-origin-check  Accept server commands from any address; needed
                             when a proxy or NAT rewrites the source address
  --disable-flood-control    Do not block addresses that connect too often
  --disable-bwm              Do not limit the upload speed
  --disable-download-bwm     Do not limit the gallery download speed. Without a
                             limit, up to four files of a gallery are
                             downloaded at once; with one, one at a time
  --disable-server-header    Do not send the Server header, by which scanners
                             would tell that this is an H@H client
  --sni-strict               Show the certificate only to those who ask for a
                             name on it, so that scanners trying the bare
                             address do not see whose it is. May turn away
                             visitors that would otherwise have been served
  --enable-metrics           Answer /metrics on the same port with the client's
                             counters in the OpenMetrics format, for Prometheus.
                             Only this machine and private addresses are
                             answered, unless --metrics-token is given; to
                             anyone else there is no such page
  --metrics-token=TOKEN      With --enable-metrics: answer /metrics only to
                             requests that carry the header \"Authorization:
                             Bearer TOKEN\", wherever they come from, this
                             machine included. TOKEN has to be at least 16
                             visible ASCII characters. Better written in FILE:
                             a command line can be read by the other users of
                             the machine
  --enable-h3                Experimental: answer over HTTP/3 as well, on the UDP
                             port with the number of the port the client listens
                             on. Visitors are told to come to that number, so it
                             has to be open and reachable from outside under the
                             same number. Does nothing with --nat-punch
  --proxy=URL                Fetch files from upstream through this proxy:
                             socks5://[USER:PASSWORD@]HOST:PORT or http://...
                             When it cannot be reached, and on the last try of
                             a download, the client connects directly
  --image-proxy-host=HOST    The same proxy, the way the official client names
                             it; --proxy takes precedence
  --image-proxy-type=TYPE    socks (default) or http
  --image-proxy-port=PORT    Default: 1080 for socks, 8080 for http. The client
                             does not start when a type or a port is given
                             but no proxy to go with it
  --dns=LIST                 Comma-separated ADDRESS[:PORT] of the DNS servers
                             to look names up with, asked one after another
                             until one answers (default: 8.8.8.8,8.8.4.4,
                             Google's), or system for those that
                             /etc/resolv.conf lists. /etc/hosts comes first
                             either way, and a name without a dot in it, such
                             as a container's, is always left to the system's
  --dscp=N                   Mark the packets of every connection that leaves
                             this machine or is accepted on it with DSCP N
                             (1-63), for a router or a proxy to tell this
                             client's traffic by; 0 (default) leaves them alone

Limits of your own:
  --limit-connections=N      Serve at most N connections at a time; one that
                             comes while they are all taken is turned away
  --limit-connections-per-address=N
                             Serve at most N connections from one address at
                             a time
  --limit-upload=N           Send at most N bytes per second, all connections
                             together; 5000000 is 5 MB/s
  --limit-upload-per-connection=N
                             Send at most N bytes per second on any one
                             connection

NAT traversal:
  --nat-forward              Have the router forward the port the client listens
                             on to this machine, over NAT-PMP or UPnP, for as
                             long as the client runs; with --enable-h3 the UDP
                             port as well. With Docker this needs --network host
  --nat-punch                For a full cone NAT (NAT1) on which no port can be
                             forwarded, such as a carrier's: keep a port open
                             through the NAT and listen on it. The NAT picks the
                             public port: it is logged at startup and has to be
                             set on the H@H settings page, by you, by a script
                             (--nat-notify-command) or by the client itself
                             (HATH_IPB_MEMBER_ID, below). The client exits when
                             it cannot reach e-hentai.org, where that page is.
                             --port then names the local port (default: any).
                             With a router of your own between this machine and
                             that NAT, add --nat-forward so that it lets the
                             connections in
  --nat-notify-command=PATH  Run PATH <public-ip> <public-port> once the port is
                             open and wait for it to finish, so that a script
                             can update the settings page
  --nat-stun-servers=LIST    Comma-separated HOST[:PORT] of STUN servers that
                             answer over TCP. --nat-punch goes ahead only when
                             two of them see this machine at the same address
  --nat-keepalive-host=HOST[:PORT]
                             HTTP server that keeps the mapping alive
                             (default: www.baidu.com)
  --nat-probe                Look at how connections from outside can get in to
                             this machine, say which of the options above can
                             be used, and exit. It only looks: the router is
                             asked whether it forwards ports and what its outer
                             address is, two STUN servers what address they
                             see, and e-hentai.org for a page, as --nat-punch
                             has to reach it. Nothing is changed on the router,
                             and the client does not log in. Goes by --host,
                             --interface, --dns, --proxy and --nat-stun-servers.
                             Only on the command line

Cache:
  --verify-cache             Check the SHA-1 of every cached file before the
                             client starts serving
  --force-background-scan    With --verify-cache, start serving at once and check
                             the files in the background
  --rescan-cache             Look at every cached file at startup instead of
                             relying on the state saved by the last run
  --shared-cache             Share the cache directory with other clients on
                             this machine, each of them started with this
                             option: a file that several of them are to hold
                             is then kept once. The other four directories
                             stay each client's own, see below
  --disable-file-verification
                             Do not check cached files while they are served
  --skip-free-space-check    Do not check the free disk space
  --filesystem-blocksize=N   Block size used to estimate disk usage (default: 4096)
  --max-allowed-filesize=N   Largest file to accept from upstream, in bytes
  --max-filename-length=N    Longest gallery directory name (default: 125)

Process:
  --worker-threads=N         Serve on N threads, 1 to 1024 (default: one per
                             CPU core); fewer take less memory. Waiting for
                             the disk and checking files is done on further
                             threads, which come and go as they are needed

  --help, -h                 Show this help
  --version, -V              Show the version

The client ID and key are read from the environment variables HATH_CLIENT_ID
and HATH_CLIENT_KEY, or else from <data-dir>/client_login. When neither exists
and a terminal is attached, they are asked for and saved to that file.

With --nat-punch, the client checks that e-hentai.org can be reached before it
punches the hole, through --proxy when there is one, and exits when it cannot:
the port that the NAT picks has to be set on the H@H settings page there. The
client sets it itself when the environment variables HATH_IPB_MEMBER_ID and
HATH_IPB_PASS_HASH hold the cookies ipb_member_id and ipb_pass_hash of the
account at e-hentai.org that the client belongs to. What it checks then is that
it can read that page, and it also exits when it cannot set the port once the
hole is punched. Only the port is changed. The client does not start when the
two are set without --nat-punch.

Each of the five directories is for one running client: a client pointed at
one that another running client is using does not start. The cache directory
can be shared when every client that uses it is started with --shared-cache.
Each of them then counts, prunes and cleans up only the static ranges assigned
to it, and writes them down in hath-rs_clients in that directory so that the
others leave its files alone. Only what several clients are assigned is kept
once: the startup log says how many static ranges that is. A client without
the option does not start in a directory where others are written down, as it
would delete their files. After retiring a client, delete what it wrote there
by hand, and the directories of the static ranges that only it had.

The --limit options are limits of this machine's own, kept apart from those the
H@H server sets for the client, which hold as before: a connection has to pass
both. 0, the default, is no limit. The H@H server and the local network are not
limited. Over HTTP/3 each request counts as a connection. With
--disable-ip-origin-check every address counts as the H@H server, so the client
does not start when a limit is given along with it.

The --limit options written in FILE can be changed while the client runs,
without a restart: the client reads FILE again every few seconds and goes by
the --limit options it finds there, taking one that is no longer there as 0. A
limit given on the command line stays as it is. A new limit on connections
turns away those that come after it and lets those being served finish; a new
limit on speed holds for responses on their way as well. Every other option is
read at startup only. While FILE cannot be read, or has something wrong in it,
the limits stay as they are.

An option that is not known, or a value that its option cannot take, keeps the
client from starting, on the command line as well as in FILE. Switches take
true or false; on the command line, naming one is enough to turn it on.

Option names are case-insensitive; - and _ are interchangeable. Command lines
written for hath-rust work as they are: -p PORT, -pPORT, and the value of
--port, --host, --cache-dir, --data-dir, --download-dir, --log-dir, --temp-dir,
--max-connection, --proxy and --rpc-server-ip given as a separate argument.
";
