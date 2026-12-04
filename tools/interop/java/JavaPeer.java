// A FrostWire IceBridge node driven over stdin/stdout, for the Rust interop tests. It assembles the
// production classes (RudpServer + RudpSessionManager + PeerRegistry) exactly as IceBridgeServer
// does, minus HTTP, DHT and discovery. Nothing here changes the FrostWire checkout.
//
//   args:   <seed-hex> <host> <port> [quiet]   (quiet: count messages, print no RECV lines)
//   stdout: READY <pub-hex> <port>
//           RECV <source-pub-hex> <payload-hex>        (one per delivered message)
//           OK | ERR <why>                             (answer to register)
//           SEND true|false                            (answer to send)
//           PROBE NONE|PENDING|ESTABLISHED [pub-hex]   (answer to probe)
//           SESSIONS <n>                               (answer to sessions)
//           STATS received=<n>                         (answer to stats)
//   stdin:  register <pub-hex> <host> <port> <FORWARDER|CLIENT|BOTH>
//           send <target-pub-hex> <payload-hex>
//           probe <host> <port> [cancel]
//           sessions
//           stats
//           quit
package icebridge.interop;

import com.frostwire.search.relay.IdentityKeys;
import com.frostwire.search.relay.icebridge.IceBridgeConfig;
import com.frostwire.search.relay.icebridge.IceBridgeMetrics;
import com.frostwire.search.relay.icebridge.peer.PeerRecord;
import com.frostwire.search.relay.icebridge.peer.PeerRegistry;
import com.frostwire.search.relay.icebridge.udp.RudpServer;
import com.frostwire.search.relay.icebridge.udp.RudpSessionManager;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.util.HexFormat;
import java.util.concurrent.atomic.AtomicLong;

public final class JavaPeer {
  private static final HexFormat HEX = HexFormat.of();
  private static final AtomicLong RECEIVED = new AtomicLong();

  private JavaPeer() {}

  public static void main(String[] args) throws Exception {
    IdentityKeys identity = IdentityKeys.fromSeed(HEX.parseHex(args[0].trim()));
    IceBridgeConfig config =
        IceBridgeConfig.newBuilder()
            .host(args[1])
            .rudpPort(Integer.parseInt(args[2]))
            .role(IceBridgeConfig.Role.BOTH)
            .build();
    boolean quiet = args.length > 3 && args[3].equals("quiet");
    PeerRegistry registry = new PeerRegistry(config);
    IceBridgeMetrics metrics = new IceBridgeMetrics();
    RudpSessionManager manager =
        new RudpSessionManager(
            identity,
            registry,
            metrics,
            (sourcePub, payload) -> {
              RECEIVED.incrementAndGet();
              if (quiet) {
                return;
              }
              synchronized (System.out) {
                System.out.println("RECV " + HEX.formatHex(sourcePub) + " " + HEX.formatHex(payload));
                System.out.flush();
              }
            });
    RudpServer server = new RudpServer(config, manager);
    server.start();
    out("READY " + HEX.formatHex(identity.ed25519PubRaw()) + " " + server.port());
    BufferedReader in = new BufferedReader(new InputStreamReader(System.in));
    String line;
    while ((line = in.readLine()) != null) {
      String[] p = line.trim().split("\\s+");
      switch (p[0]) {
        case "register":
          {
            boolean ok =
                registry.register(
                    new PeerRecord(
                        HEX.parseHex(p[1]),
                        p[2],
                        Integer.parseInt(p[3]),
                        IceBridgeConfig.Role.valueOf(p[4]),
                        System.currentTimeMillis(),
                        "interop"));
            out(ok ? "OK" : "ERR rejected");
            break;
          }
        case "send":
          out("SEND " + manager.deliver(HEX.parseHex(p[1]), HEX.parseHex(p[2])));
          break;
        case "probe":
          {
            RudpSessionManager.ProbeResult r =
                manager.probe(p[1], Integer.parseInt(p[2]), p.length > 3 && p[3].equals("cancel"));
            out(
                "PROBE "
                    + r.state()
                    + (r.pub() != null ? " " + HEX.formatHex(r.pub()) : ""));
            break;
          }
        case "sessions":
          out("SESSIONS " + manager.sessionCount());
          break;
        case "stats":
          out("STATS received=" + RECEIVED.get());
          break;
        case "quit":
          server.close();
          System.exit(0);
          break;
        default:
          out("ERR unknown command");
      }
    }
    server.close();
  }

  private static void out(String s) {
    synchronized (System.out) {
      System.out.println(s);
      System.out.flush();
    }
  }
}
