// FrostWire's own control-API client (IceBridgeClient) driven over stdin/stdout, for the Rust
// interop tests: the Rust node's HTTP control surface must satisfy the Java client.
//
//   args:   <control-port> <token> <seed-hex>
//   stdin:  health | rudp | register <host> <port> | route <pub-hex> <host> <port> |
//           lookup <count> | probe <host> <port> | send <pub-hex> <protocol> <payload-hex> |
//           poll <count> | listen | quit
//   stdout: one line per command: HEALTH <bool>, RUDP <port>, REGISTER <bool>, ROUTE <bool>,
//           LOOKUP <n> <pub-hex,...>, PROBE <state> <pub-hex|->, SEND <bool>,
//           POLLED <n> <source-hex>:<protocol>:<payload-hex> ..., LISTENING, and from then on
//           HEARD <source-hex>:<payload-hex> for each message FrostWire's search gets
package icebridge.interop;

import com.frostwire.search.relay.IdentityKeys;
import com.frostwire.search.relay.icebridge.IceBridgeConfig;
import com.frostwire.search.relay.icebridge.client.IceBridgeClient;
import com.frostwire.search.relay.icebridge.client.IceBridgeSearchTransport;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.util.HexFormat;
import java.util.List;

public final class ControlClient {
  private static final HexFormat HEX = HexFormat.of();

  private ControlClient() {}

  public static void main(String[] args) throws Exception {
    IceBridgeClient client = new IceBridgeClient(Integer.parseInt(args[0]));
    client.setAuthToken(args[1]);
    IdentityKeys identity = IdentityKeys.fromSeed(HEX.parseHex(args[2]));
    BufferedReader in = new BufferedReader(new InputStreamReader(System.in));
    String line;
    while ((line = in.readLine()) != null) {
      String[] p = line.trim().split("\\s+");
      switch (p[0]) {
        case "health":
          out("HEALTH " + client.health());
          break;
        case "rudp":
          out("RUDP " + client.rudpPort(5_000));
          break;
        case "register":
          out("REGISTER " + client.register(identity, p[1], Integer.parseInt(p[2]), IceBridgeConfig.Role.CLIENT));
          break;
        case "route":
          out("ROUTE " + client.route(HEX.parseHex(p[1]), p[2], Integer.parseInt(p[3]), IceBridgeConfig.Role.BOTH));
          break;
        case "lookup":
          {
            var peers = client.lookup(Integer.parseInt(p[1]));
            StringBuilder sb = new StringBuilder();
            for (var peer : peers) {
              if (sb.length() > 0) sb.append(',');
              sb.append(HEX.formatHex(java.util.Base64.getUrlDecoder().decode(peer.pub)))
                  .append('@')
                  .append(peer.host)
                  .append(':')
                  .append(peer.rudpPort)
                  .append(':')
                  .append(peer.role);
            }
            out("LOOKUP " + peers.size() + " " + sb);
            break;
          }
        case "probe":
          {
            var r = client.probe(p[1], Integer.parseInt(p[2]), false);
            out("PROBE " + r.state() + " " + (r.pub() == null ? "-" : HEX.formatHex(r.pub())));
            break;
          }
        case "send":
          out("SEND " + client.send(HEX.parseHex(p[1]), Integer.parseInt(p[2]), HEX.parseHex(p[3])));
          break;
        case "poll":
          {
            List<IceBridgeClient.InboundMessage> messages = client.poll(Integer.parseInt(p[1]));
            StringBuilder sb = new StringBuilder();
            for (var m : messages) {
              sb.append(' ')
                  .append(HEX.formatHex(m.sourcePub()))
                  .append(':')
                  .append(m.protocolId())
                  .append(':')
                  .append(HEX.formatHex(m.payload()));
            }
            out("POLLED " + messages.size() + sb);
            break;
          }
        case "listen":
          {
            IceBridgeSearchTransport transport = new IceBridgeSearchTransport(client);
            transport.addListener(
                (source, payload, receivedMs) ->
                    out("HEARD " + HEX.formatHex(source) + ":" + HEX.formatHex(payload)));
            transport.start();
            out("LISTENING");
            break;
          }
        case "quit":
          client.close();
          System.exit(0);
          break;
        default:
          out("ERR unknown command");
      }
    }
  }

  private static void out(String s) {
    synchronized (System.out) {
      System.out.println(s);
      System.out.flush();
    }
  }
}
