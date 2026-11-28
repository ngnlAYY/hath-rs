import hath.base.HentaiAtHomeClient;
import hath.base.HTTPResponse;
import hath.base.HTTPResponseProcessor;
import hath.base.HTTPResponseProcessorSpeedtest;
import hath.base.HTTPServer;
import hath.base.HTTPSession;
import hath.base.HVFile;
import hath.base.ProxyFileDownloader;
import hath.base.ServerHandler;
import hath.base.ServerResponse;
import hath.base.Settings;
import hath.base.Tools;

import com.sun.net.httpserver.HttpServer;
import java.io.File;
import java.io.PrintWriter;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URL;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

// 用官方 Java 客户端 1.6.6 的真实代码生成 vectors.tsv，供 tests/golden.rs 对照。
// 接受与否的判定全部来自官方的 HTTPResponse.parseRequest，而不是这里重写的逻辑。
//
// 在一个空目录里运行（官方代码会在当前目录创建 data、log、cache 等目录）：
//   javac -nowarn -d classes <官方源码>/src/hath/base/*.java <本仓库>/crates/hath-protocol/tests/golden/Golden.java
//   java -cp classes Golden <本仓库>/crates/hath-protocol/tests/golden/vectors.tsv
public class Golden {
	static final int CID = 12345;
	static final String KEY = "abcdefghij0123456789";
	static final String HASH = "0a1b2c3d4e5f60718293a4b5c6d7e8f901234567";
	static final String FILE = HASH + "-123456-1280-1810-jpg";
	static final String OTHER_RANGE_FILE = "0a1c" + FILE.substring(4);
	static final int NOW = 1700000000;

	static PrintWriter out;

	// parseRequest 交给客户端其余部分去做的事：只记录下来，不真的去做
	static final List<String> calls = new ArrayList<String>();

	static class FakeClient extends HentaiAtHomeClient {
		private final ServerHandler handler = new ServerHandler(this) {
			public URL[] getStaticRangeFetchURL(String fileindex, String xres, String fileid) {
				calls.add("srfetch " + fileindex + ";" + xres + ";" + fileid);
				return null;
			}

			public boolean refreshServerSettings() {
				calls.add("refresh_settings");
				return true;
			}
		};

		FakeClient() {
			super(null, new String[0]);
		}

		// 父类的构造函数会启动一个执行 run 的线程；真正的启动流程不能跑起来
		public void run() {
		}

		public ServerHandler getServerHandler() {
			return handler;
		}

		public synchronized void startDownloader() {
			calls.add("start_downloader");
		}

		public void setCertRefresh() {
			calls.add("refresh_certs");
		}
	}

	static final FakeClient CLIENT = new FakeClient();

	// parseRequest 只通过这三个方法接触会话，所以不需要真实的套接字
	static class FakeSession extends HTTPSession {
		private final HTTPServer server = new HTTPServer(CLIENT);

		FakeSession() {
			super(null, 0, false, null);
		}

		public HTTPServer getHTTPServer() {
			return server;
		}

		public InetAddress getSocketInetAddress() {
			return InetAddress.getLoopbackAddress();
		}

		public String toString() {
			return "{golden}";
		}
	}

	static void emit(Object... fields) {
		StringBuilder line = new StringBuilder();
		for(Object field : fields) {
			if(line.length() > 0) {
				line.append('\t');
			}
			line.append(String.valueOf(field).replace("\n", "\\n").replace("\r", "\\r"));
		}
		out.println(line);
	}

	// 在服务器时间恰为 serverTime 时让官方代码处理一个请求，返回 HTTP 状态码
	static int statusAt(int serverTime, String request) {
		while(true) {
			Settings.updateSetting("server_time", "" + serverTime);
			HTTPResponse response = new HTTPResponse(new FakeSession());
			response.parseRequest(request, false);
			if(Settings.getServerTime() == serverTime) {
				// 处理期间没有跨秒，结果有效
				return response.getResponseStatusCode();
			}
		}
	}

	static String verdict(int status) {
		return status == 403 ? "reject" : "accept";
	}

	public static void main(String[] args) throws Exception {
		Settings.initializeDirectories();
		Files.write(new File(Settings.getDataDir(), Settings.CLIENT_LOGIN_FILENAME).toPath(), (CID + "-" + KEY).getBytes());
		if(!Settings.loadClientLoginFromFile()) {
			throw new IllegalStateException("client_login was not loaded");
		}

		out = new PrintWriter(args[0], "UTF-8");
		emit("credentials", CID + "-" + KEY);
		hvfiles();
		settings();
		queries();
		keystamps();
		servercmds();
		speedtests();
		hathRequest();
		responses();
		routes();
		out.close();
		System.exit(0);
	}

	static void hvfiles() {
		String[] ids = {
			FILE,
			HASH + "-123456-jpg",
			HASH + "-1-png", HASH + "-1-gif", HASH + "-1-mp4", HASH + "-1-wbm", HASH + "-1-wbp", HASH + "-1-avf", HASH + "-1-jxl",
			HASH + "-007-0010-0020-png",
			HASH + "-100-0-600-jpg",
			HASH + "-0-jpg",
			HASH + "-2147483647-jpg",
			HASH + "-2147483648-jpg",
			HASH + "-12345678901-jpg",
			HASH + "-100-99999-99999-jpg",
			HASH + "-100-123456-1-jpg",
			HASH + "-100-1-123456-jpg",
			HASH + "-100-bmp", HASH + "-100-webp", HASH + "-100-JPG",
			HASH.toUpperCase() + "-100-jpg",
			HASH.substring(1) + "-100-jpg",
			HASH + "0-100-jpg",
			HASH.replace('a', 'g') + "-100-jpg",
			HASH + "--jpg", HASH + "-100-", HASH + "-100", HASH + "-100-1280-jpg", HASH + "-100-1-2-3-jpg",
			HASH + "-+100-jpg", HASH + "- 100-jpg", HASH + "-100-jpg\n", " " + HASH + "-100-jpg", "",
		};
		for(String id : ids) {
			HVFile file = HVFile.getHVFileFromFileid(id);
			emit("hvfile", id, file == null ? "null" : file.getFileid() + "|" + file.getSize() + "|" + file.getType() + "|" + file.getMimeType() + "|" + file.getStaticRange() + "|" + file.getLocalFileRef().getPath());
		}
	}

	static String snapshot() {
		return Settings.getClientPort() + "|" + Settings.getThrottleBytesPerSec() + "|" + Settings.getDiskLimitBytes() + "|" + Settings.getDiskMinRemainingBytes() + "|" + Settings.getMaxConnections() + "|" + Settings.getStaticRangeCount() + "|" + Settings.isStaticRange(FILE) + "|" + Settings.isStaticRange(OTHER_RANGE_FILE) + "|" + Settings.getClientHost() + "|" + Settings.getRPCPath() + "|" + Settings.isVerifyCache() + "|" + Settings.getFileSystemBlockSize();
	}

	// Settings 是全局静态状态，所以这是一条累积的序列：每应用一条就记录一次完整快照
	static void settings() {
		String[][] sequence = {
			{"throttle_bytes", "0"},
			{"throttle_bytes", "123456"},
			{"Throttle-Bytes", "9999999"},
			{"max_connections", "77"},
			{"max_connections", "0"},
			{"port", "443"},
			{"port", "8443"},
			{"disklimit_bytes", "1000"},
			{"disklimit_bytes", "500"},
			{"disklimit_bytes", "2000"},
			{"diskremaining_bytes", "12345"},
			{"static_ranges", "0a1b;ffff;abc;;0a1b;12345"},
			{"static_range_count", "42"},
			{"static_ranges", "0a1c"},
			{"static_ranges", ""},
			{"host", "::ffff:1.2.3.4"},
			{"rpc_path", "17/rpc?"},
			{"throttle_bytes", "abc"},
			{"no_such_setting", "1"},
			{"verify_cache", "true"},
			{"verify_cache", "TRUE"},
			{"verify_cache", "true"},
			{"verify_cache", "false"},
			{"filesystem_blocksize", "512"},
			{"filesystem_blocksize", "0"},
			{"filesystem_blocksize", "abc"},
		};
		emit("probe", FILE, OTHER_RANGE_FILE);
		emit("settings_default", snapshot());
		for(String[] entry : sequence) {
			// 与官方的 parseArgs / parseAndUpdateSettings 一样，由调用方把键转成小写
			boolean applied = Settings.updateSetting(entry[0].toLowerCase(), entry[1]);
			emit("setting", entry[0], entry[1], applied, snapshot());
		}
	}

	static void queries() {
		String[][] cases = {
			{"server_stat", ""},
			{"client_login", ""},
			{"still_alive", "resume"},
			{"get_blacklist", "259200"},
			{"srfetch", "7;org;" + FILE},
			{"dlfetch", "1234;5;67;780;2"},
		};
		Pattern acttime = Pattern.compile("&acttime=(-?\\d+)&");
		for(int i = 0; i < cases.length; i++) {
			Settings.updateSetting("server_time", "" + (NOW + i * 1000));
			String query = ServerHandler.getURLQueryString(cases[i][0], cases[i][1]);
			Matcher matcher = acttime.matcher(query);
			if(!matcher.find()) {
				throw new IllegalStateException("no acttime in " + query);
			}
			emit("query", cases[i][0], cases[i][1], matcher.group(1), query);
		}
	}

	static String keystamp(int time, String fileid) {
		return time + "-" + Tools.getSHA1String(time + "-" + fileid + "-" + KEY + "-hotlinkthis").substring(0, 10);
	}

	static void keystamps() {
		String good = keystamp(NOW, FILE);
		Object[][] cases = {
			{good, NOW},
			{good, NOW + 899}, {good, NOW + 900},
			{good, NOW - 899}, {good, NOW - 900},
			{good.toUpperCase(), NOW},
			{NOW + "-0000000000", NOW},
			{good.substring(0, good.length() - 1), NOW},
			{good + "0", NOW},
			{"" + NOW, NOW},
			{NOW + "-", NOW},
			{"x" + good.substring(good.indexOf('-')), NOW},
			{keystamp(NOW, HASH + "-123456-jpg"), NOW},
			{keystamp(NOW + 1, FILE), NOW},
		};
		for(Object[] c : cases) {
			// 故意不带 fileindex 和 xres：keystamp 通过时官方代码返回 404，不通过时返回 403
			int status = statusAt((Integer) c[1], "GET /h/" + FILE + "/keystamp=" + c[0] + "/x.jpg HTTP/1.1");
			emit("keystamp", FILE, c[0], c[1], verdict(status), status);
		}
	}

	static String servercmdKey(String command, String additional, int time) {
		return Tools.getSHA1String("hentai@home-servercmd-" + command + "-" + additional + "-" + CID + "-" + time + "-" + KEY);
	}

	static void servercmds() {
		// 让回环地址通过 RPC 服务器来源检查；签名和时效检查不受影响
		Settings.updateSetting("disable_ip_origin_check", "true");
		String good = servercmdKey("still_alive", "", NOW);
		Object[][] cases = {
			{"still_alive", "", NOW, good, NOW},
			{"still_alive", "", NOW, good, NOW + 300}, {"still_alive", "", NOW, good, NOW + 301},
			{"still_alive", "", NOW, good, NOW - 300}, {"still_alive", "", NOW, good, NOW - 301},
			{"still_alive", "", NOW, good.toUpperCase(), NOW},
			{"still_alive", "", NOW + 1, good, NOW},
			{"speed_test", "", NOW, good, NOW},
			{"speed_test", "testsize=1000", NOW, servercmdKey("speed_test", "testsize=1000", NOW), NOW},
			{"speed_test", "testsize=2000", NOW, servercmdKey("speed_test", "testsize=1000", NOW), NOW},
		};
		for(Object[] c : cases) {
			int status = statusAt((Integer) c[4], "GET /servercmd/" + c[0] + "/" + c[1] + "/" + c[2] + "/" + c[3] + " HTTP/1.1");
			emit("servercmd", c[0], c[1], c[2], c[3], c[4], verdict(status), status);
		}
	}

	static String speedtestKey(int size, int time) {
		return Tools.getSHA1String("hentai@home-speedtest-" + size + "-" + time + "-" + CID + "-" + KEY);
	}

	static void speedtests() {
		String good = speedtestKey(1000000, NOW);
		Object[][] cases = {
			{1000000, NOW, good, NOW},
			{1000000, NOW, good, NOW + 300}, {1000000, NOW, good, NOW + 301},
			{1000000, NOW, good, NOW - 300}, {1000000, NOW, good, NOW - 301},
			{1000001, NOW, good, NOW},
			{1000000, NOW + 1, good, NOW},
			{1000000, NOW, good.toUpperCase(), NOW},
		};
		for(Object[] c : cases) {
			int status = statusAt((Integer) c[3], "GET /t/" + c[0] + "/" + c[1] + "/" + c[2] + " HTTP/1.1");
			emit("speedtest", c[0], c[1], c[2], c[3], verdict(status), status);
		}
	}

	// 让官方的 ProxyFileDownloader 向本地服务器发起一次真实请求，记录它发送的 Hath-Request 头
	static void hathRequest() throws Exception {
		final String[] seen = new String[1];
		HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
		server.createContext("/", exchange -> {
			seen[0] = exchange.getRequestHeaders().getFirst("Hath-Request");
			exchange.sendResponseHeaders(404, -1);
			exchange.close();
		});
		server.start();
		URL source = new URL("http://127.0.0.1:" + server.getAddress().getPort() + "/");
		new ProxyFileDownloader(null, FILE, new URL[] { source }).initialize();
		server.stop(0);
		if(seen[0] == null) {
			throw new IllegalStateException("no Hath-Request header was received");
		}
		emit("hath_request", FILE, seen[0]);
	}

	// 服务器对响应的签名。tail 是被签名的数据行，每行各带一个前导换行
	static String responseHash(int time, String tail) {
		return Tools.getSHA1String(time + "-" + KEY + tail);
	}

	static String okResponse(int time, String tail) {
		return "OK-" + time + "-" + responseHash(time, tail) + tail;
	}

	// 让官方的 ServerResponse 经过一次真实的 HTTP 往返，解析构造出来的响应体。
	// 不包含空响应体：官方把它当作失败码为空串的 FAIL，hath-rs 则视为没有响应（见 src/rpc/mod.rs 的测试）
	static void responses() throws Exception {
		final byte[][] body = new byte[1][];
		HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
		server.createContext("/", exchange -> {
			exchange.sendResponseHeaders(200, body[0].length);
			exchange.getResponseBody().write(body[0]);
			exchange.close();
		});
		server.start();
		URL url = new URL("http://127.0.0.1:" + server.getAddress().getPort() + "/");

		String stat = "\nserver_time=" + NOW + "\nmin_client_build=176\ncur_client_build=181";
		String[] cases = {
			okResponse(NOW, ""),
			okResponse(NOW, "") + "\n",
			okResponse(NOW, stat),
			okResponse(NOW, stat) + "\n",
			okResponse(NOW, stat) + "\n\n\n",
			// 服务器若把末尾的换行也签进去：官方先丢掉末尾的空行，所以对不上
			"OK-" + NOW + "-" + responseHash(NOW, "\nfoo\n") + "\nfoo\n",
			okResponse(NOW, "\nfoo\n\nbar"),
			okResponse(NOW, "\n\nbar"),
			okResponse(NOW, "\nfoo\r\nbar\r") + "\n",
			okResponse(NOW, "\nfoo").replace("\nfoo", "\r\nfoo"),
			okResponse(NOW, "\nfoo=1").replace("foo=1", "foo=2"),
			"OK-" + NOW + "-" + responseHash(NOW + 1, stat) + stat,
			"OK-" + NOW + "-" + responseHash(NOW, stat).toUpperCase() + stat,
			"OK-" + NOW + "-0000000000000000000000000000000000000000",
			"OK-007-" + responseHash(7, "\nfoo") + "\nfoo",
			"OK-+7-" + responseHash(7, "\nfoo") + "\nfoo",
			"OK-7-" + responseHash(7, "") + "-extra",
			"OK-7-" + responseHash(7, "") + "-",
			"OK-7-" + responseHash(7, "") + " ",
			"OK-abc-" + responseHash(7, ""),
			"OK--7-" + responseHash(7, ""),
			"OK-99999999999-" + responseHash(7, ""),
			"OK-7",
			"OK-7-",
			"OK-",
			"OK",
			"ok-7-" + responseHash(7, ""),
			"TEMPORARILY_UNAVAILABLE",
			"TEMPORARILY_UNAVAILABLE come back later\nfoo",
			" TEMPORARILY_UNAVAILABLE",
			"KEY_EXPIRED",
			"KEY_EXPIRED\n",
			"FAIL_CONNECT_TEST",
			"FAIL_STARTUP_LOOP\ndetail",
			"\n",
			"\n\n",
			"\n" + okResponse(NOW, ""),
		};
		for(String c : cases) {
			body[0] = c.getBytes("ISO-8859-1");
			String status;
			String detail;
			int count = 0;
			try {
				ServerResponse response = ServerResponse.getServerResponse(url, null);
				if(response.getResponseStatus() == ServerResponse.RESPONSE_STATUS_OK) {
					status = "ok";
					detail = String.join("\n", response.getResponseText());
					count = response.getResponseText().length;
				}
				else {
					status = response.getResponseStatus() == ServerResponse.RESPONSE_STATUS_NULL ? "null" : "fail";
					detail = response.getFailCode();
				}
			}
			catch(RuntimeException e) {
				// 官方代码不检查 OK 行的格式，格式不对时直接抛出异常
				status = "exception";
				detail = e.getClass().getSimpleName();
			}
			emit("response", c, status, detail, count);
		}
		server.stop(0);
	}

	// 在服务器时间恰为 NOW 时让官方的 parseRequest 处理一个请求，记录它的去向：
	// 交给客户端其余部分的调用，以及最终的状态码和响应
	static void route(String target, boolean fromRpcServer) throws Exception {
		Settings.updateSetting("disable_ip_origin_check", "" + fromRpcServer);
		String kind;
		String detail;
		do {
			Settings.updateSetting("server_time", "" + NOW);
			calls.clear();
			HTTPResponse response = new HTTPResponse(new FakeSession());
			try {
				response.parseRequest("GET " + target + " HTTP/1.1", false);
				HTTPResponseProcessor processor = response.getHTTPResponseProcessor();
				int status = response.getResponseStatusCode();
				int length = processor.getContentLength();
				if(processor instanceof HTTPResponseProcessorSpeedtest) {
					kind = "speedtest";
					detail = status + "|" + length;
				}
				else {
					byte[] body = new byte[Math.max(length, 0)];
					if(length > 0) {
						ByteBuffer buffer = processor.getPreparedTCPBuffer();
						if(buffer.remaining() != length) {
							throw new IllegalStateException("body does not fit in one packet: " + target);
						}
						buffer.get(body);
					}
					kind = "text";
					detail = status + "|" + processor.getContentType() + "|" + processor.getHeader() + "|" + new String(body, "ISO-8859-1");
				}
			}
			catch(NumberFormatException e) {
				// 官方代码不检查数字的格式；会话线程在这里中止，连接不发任何响应就关闭
				kind = "exception";
				detail = e.getClass().getSimpleName();
			}
		} while(Settings.getServerTime() != NOW);
		emit("route", target, fromRpcServer, NOW, String.join(",", calls), kind, detail);
	}

	static void routes() throws Exception {
		String stamp = "keystamp=" + keystamp(NOW, FILE);
		String args = stamp + ";fileindex=7;xres=org";
		// 官方接受、但不是规范写法的 fileid
		String loose = HASH + "-007-0010-0020-png";
		String bmp = HASH + "-100-bmp";
		String test = "/t/1000000/" + NOW + "/" + speedtestKey(1000000, NOW);
		String alive = "/servercmd/still_alive//" + NOW + "/" + servercmdKey("still_alive", "", NOW);
		String[] targets = {
			"/h/" + FILE + "/" + args + "/x.jpg",
			"/h/" + FILE + "/" + args,
			"/h/" + FILE + "/" + args + "/",
			"/h/" + FILE + "/" + args + "/a/b/c.jpg?x=1",
			"/h/" + FILE + "/" + stamp + ";fileindex=123;xres=780/x.jpg",
			"/h/" + FILE + "/xres=org;fileindex=7;" + stamp + "/x.jpg",
			"/h/" + FILE + "/keystamp=0-0;" + args + ";fileindex=8/x.jpg",
			"/h/" + FILE + "/" + args + ";keystamp=0-0/x.jpg",
			"/h/" + FILE + "/" + args + ";;x;=;a=;=b/x.jpg",
			"/h/" + FILE + "/" + args.replace("=", "%3d") + "/x.jpg",
			"/h/" + FILE + "/" + args.replace("=", "%3D") + "/x.jpg",
			"/h/" + loose + "/keystamp=" + keystamp(NOW, loose) + ";fileindex=7;xres=org/x.png",
			"/h/" + bmp + "/keystamp=" + keystamp(NOW, bmp) + ";fileindex=7;xres=org/x.bmp",
			"/h/" + bmp + "/" + args + "/x.bmp",
			"/h/" + FILE + "/" + stamp + ";fileindex=7/x.jpg",
			"/h/" + FILE + "/" + stamp + ";xres=org/x.jpg",
			"/h/" + FILE + "/" + stamp + ";fileindex=;xres=org/x.jpg",
			"/h/" + FILE + "/" + stamp + ";fileindex=-7;xres=org/x.jpg",
			"/h/" + FILE + "/" + stamp + ";fileindex=7a;xres=org/x.jpg",
			"/h/" + FILE + "/" + stamp + ";fileindex=7;xres=ORG/x.jpg",
			"/h/" + FILE + "/" + stamp + ";fileindex=7;xres=org1/x.jpg",
			"/h/" + FILE + "/" + stamp + ";fileindex=7;xres=1org/x.jpg",
			"/h/" + FILE + "/" + stamp + ";fileindex=7;xres=/x.jpg",
			"/h/" + FILE + "/fileindex=7;xres=org/x.jpg",
			"/h/" + FILE + "/keystamp=" + keystamp(NOW - 900, FILE) + ";fileindex=7;xres=org/x.jpg",
			"/h/" + FILE + "//x.jpg",
			"/h/" + FILE + "/",
			"/h/" + FILE,
			"/h/",
			"/h",
			"/H/" + FILE + "/" + args + "/x.jpg",
			"h/" + FILE + "/" + args + "/x.jpg",
			"//h/" + FILE + "/" + args + "/x.jpg",
			test,
			test + "/123456789",
			test + "/",
			"/t/+1000/" + NOW + "/" + speedtestKey(1000, NOW),
			"/t/0/" + NOW + "/" + speedtestKey(0, NOW),
			"/t/1000000/" + NOW + "/0000",
			"/t/abc/" + NOW + "/" + speedtestKey(1000000, NOW),
			"/t/1000000/abc/" + speedtestKey(1000000, NOW),
			"/t/1000000/" + NOW,
			"/t/",
			"/t",
			"/favicon.ico",
			"/favicon.ico/",
			"/favicon.ico/x",
			"/favicon.ico?x",
			"/robots.txt",
			"/Robots.txt",
			"/",
			"",
			"*",
			"/x",
			// 不是来自 RPC 服务器的 servercmd，签名再对也不行
			alive,
		};
		for(String target : targets) {
			route(target, false);
		}

		String proxyTest = "hostname=127.0.0.1;port=1;testsize=100;testcount=0;testtime=" + NOW + ";testkey=" + speedtestKey(100, NOW);
		String[][] commands = {
			{"still_alive", ""},
			{"STILL_ALIVE", ""},
			{"still_alive", "ignored=1"},
			{"speed_test", ""},
			{"speed_test", "testsize=2500"},
			{"speed_test", "testsize=abc"},
			{"refresh_settings", ""},
			{"start_downloader", ""},
			{"refresh_certs", ""},
			{"no_such_command", ""},
			{"threaded_proxy_test", ""},
			{"threaded_proxy_test", proxyTest},
			{"threaded_proxy_test", "protocol=https;" + proxyTest},
			{"threaded_proxy_test", proxyTest.replace("port=1", "port=abc")},
		};
		for(String[] c : commands) {
			route("/servercmd/" + c[0] + "/" + c[1] + "/" + NOW + "/" + servercmdKey(c[0], c[1], NOW), true);
		}
		route(alive + "/extra", true);
		route(alive + "/", true);
		// 签名针对还原之后的参数
		route("/servercmd/speed_test/testsize%3d2500/" + NOW + "/" + servercmdKey("speed_test", "testsize=2500", NOW), true);
		route("/servercmd/still_alive//" + NOW + "/0000", true);
		route("/servercmd/still_alive//abc/" + servercmdKey("still_alive", "", NOW), true);
		route("/servercmd/still_alive//" + NOW, true);
		route("/servercmd", true);
		route("/robots.txt", true);
	}
}
