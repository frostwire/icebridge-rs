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
//           SEARCHED rows=<n> chunks=<n> verified=<bool> names=<hex,...>   (answer to search)
//           BROWSED <n> <hexname,...>                  (answer to browse)
//           FETCHED <length|NONE> <sha256-hex>         (answer to fetch)
//           SHARED                                     (answer to share)
//   stdin:  register <pub-hex> <host> <port> <FORWARDER|CLIENT|BOTH>
//           send <target-pub-hex> <payload-hex>
//           probe <host> <port> [cancel]
//           sessions
//           stats
//           share <info-hash-hex> <name-hex> <size> <files> <publisher-pub-hex> <torrent-hex|->
//                 (makes this node answer searches, catalog browses and metadata requests)
//           search <target-pub-hex> <keywords-hex>     (a signed search, verified like FrostWire does)
//           browse <target-pub-hex>                    (CatalogBrowser.fetchCatalog)
//           fetch <target-pub-hex> <info-hash-hex>     (MeshTorrentMetadataFetcher.fetch)
//           quit
package icebridge.interop;

import com.frostwire.search.relay.CatalogBrowser;
import com.frostwire.search.relay.DistributedSearchTransport;
import com.frostwire.search.relay.IdentityKeys;
import com.frostwire.search.relay.IndexDigest;
import com.frostwire.search.relay.LocalIndex;
import com.frostwire.search.relay.LocalSharedTorrent;
import com.frostwire.search.relay.MeshTorrentMetadataFetcher;
import com.frostwire.search.relay.RelaySearchService;
import com.frostwire.search.relay.RemoteIndexFetcher;
import com.frostwire.search.relay.RemoteSearchRequest;
import com.frostwire.search.relay.RemoteSearchResponse;
import com.frostwire.search.relay.SearchPayloadCodec;
import com.frostwire.search.relay.SearchResponseVerifier;
import com.frostwire.search.relay.ShareVisibilityPolicy;
import com.frostwire.search.relay.TorrentMetadataProvider;
import com.frostwire.search.relay.icebridge.MeshEnvelope;
import com.frostwire.search.relay.icebridge.MeshProtocolId;
import com.frostwire.search.relay.icebridge.client.IncomingSearchRequestHandler;
import com.frostwire.search.relay.icebridge.IceBridgeConfig;
import com.frostwire.search.relay.icebridge.IceBridgeMetrics;
import com.frostwire.search.relay.icebridge.peer.PeerRecord;
import com.frostwire.search.relay.icebridge.peer.PeerRegistry;
import com.frostwire.search.relay.icebridge.udp.RudpServer;
import com.frostwire.search.relay.icebridge.udp.RudpSessionManager;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

public final class JavaPeer {
  private static final HexFormat HEX = HexFormat.of();
  private static final AtomicLong RECEIVED = new AtomicLong();

  private JavaPeer() {}

  /** The application transport over the rUDP session manager: IBP1 framing and listener fan-out. */
  static final class Transport implements DistributedSearchTransport {
    final List<PayloadListener> listeners = new CopyOnWriteArrayList<>();
    final ExecutorService dispatcher = Executors.newSingleThreadExecutor(r -> {
      Thread t = new Thread(r, "interop-dispatch");
      t.setDaemon(true);
      return t;
    });
    volatile RudpSessionManager manager;

    @Override
    public boolean send(byte[] targetPub, int protocolId, byte[] payload) {
      return manager.deliver(targetPub, MeshEnvelope.wrap(protocolId, payload));
    }

    @Override
    public void addListener(PayloadListener listener) {
      listeners.add(listener);
    }

    @Override
    public void removeListener(PayloadListener listener) {
      listeners.remove(listener);
    }

    void dispatch(byte[] sourcePub, byte[] wire) {
      dispatcher.execute(
          () -> {
            try {
              MeshEnvelope env = MeshEnvelope.unwrap(wire);
              for (PayloadListener l : listeners) {
                l.onPayload(sourcePub, env.payload(), System.currentTimeMillis(), env.protocolId());
              }
            } catch (IllegalArgumentException notEnveloped) {
              // an opaque payload, not an application message
            }
          });
    }
  }

  /** An in-memory index for the share command. */
  static final class Shared implements LocalIndex, TorrentMetadataProvider {
    final Map<String, LocalSharedTorrent> torrents = new LinkedHashMap<>();
    final Map<String, byte[]> files = new LinkedHashMap<>();

    @Override
    public synchronized void upsert(LocalSharedTorrent t) {
      torrents.put(t.infoHashHex(), t);
    }

    @Override
    public synchronized void delete(String ih) {
      torrents.remove(ih);
    }

    @Override
    public synchronized Optional<LocalSharedTorrent> get(String ih) {
      return Optional.ofNullable(torrents.get(ih));
    }

    @Override
    public synchronized List<LocalSharedTorrent> search(String query, int limit) {
      List<String> q = IndexDigest.tokenize(query);
      List<LocalSharedTorrent> out = new ArrayList<>();
      for (LocalSharedTorrent t : torrents.values()) {
        List<String> name = IndexDigest.tokenize(t.name());
        if (!q.isEmpty() && name.containsAll(q) && out.size() < limit) out.add(t);
      }
      return out;
    }

    @Override
    public void markPublished(String ih, long ts) {}

    @Override
    public List<String> needsRepublish(long nowSec, long thresholdSec) {
      return List.of();
    }

    @Override
    public void updateLastSeen(String ih, long ts) {}

    @Override
    public synchronized int size() {
      return torrents.size();
    }

    @Override
    public synchronized List<LocalSharedTorrent> listAll() {
      return new ArrayList<>(torrents.values());
    }

    @Override
    public synchronized byte[] torrentBytes(byte[] infoHash) {
      return files.get(HEX.formatHex(infoHash));
    }

    @Override
    public boolean isPubliclyShared(byte[] infoHashV1) {
      return true;
    }
  }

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
    Transport transport = new Transport();
    Shared shared = new Shared();
    boolean[] serving = {false};
    RudpSessionManager manager =
        new RudpSessionManager(
            identity,
            registry,
            metrics,
            (sourcePub, payload) -> {
              RECEIVED.incrementAndGet();
              transport.dispatch(sourcePub, payload);
              if (quiet) {
                return;
              }
              synchronized (System.out) {
                System.out.println("RECV " + HEX.formatHex(sourcePub) + " " + HEX.formatHex(payload));
                System.out.flush();
              }
            });
    transport.manager = manager;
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
        case "share":
          {
            byte[] ih = HEX.parseHex(p[1]);
            shared.upsert(
                new LocalSharedTorrent.Builder()
                    .infoHash(ih)
                    .name(new String(HEX.parseHex(p[2]), StandardCharsets.UTF_8))
                    .sizeBytes(Long.parseLong(p[3]))
                    .fileCount(Integer.parseInt(p[4]))
                    .publisherEd25519Pub(HEX.parseHex(p[5]))
                    .publisherNodeId(new byte[20])
                    .addedAt(System.currentTimeMillis() / 1000L)
                    .lastSeenAt(System.currentTimeMillis() / 1000L)
                    .build());
            if (!p[6].equals("-")) shared.files.put(p[1], HEX.parseHex(p[6]));
            if (!serving[0]) {
              serving[0] = true;
              RelaySearchService service =
                  new RelaySearchService(shared, identity, ShareVisibilityPolicy.INCLUDE_ALL);
              IncomingSearchRequestHandler handler =
                  new IncomingSearchRequestHandler(
                      transport, service, null, identity, shared, ShareVisibilityPolicy.INCLUDE_ALL);
              handler.setPublicCatalogEnabled(true);
              handler.setTorrentMetadataProvider(shared);
              handler.start();
            }
            out("SHARED");
            break;
          }
        case "search":
          search(transport, identity, HEX.parseHex(p[1]), new String(HEX.parseHex(p[2]), StandardCharsets.UTF_8));
          break;
        case "browse":
          {
            List<RemoteIndexFetcher.RemoteTorrentEntry> rows =
                new CatalogBrowser(identity, transport).fetchCatalog(HEX.parseHex(p[1]), 15_000);
            StringBuilder names = new StringBuilder();
            for (RemoteIndexFetcher.RemoteTorrentEntry r : rows) {
              if (names.length() > 0) names.append(',');
              names.append(HEX.formatHex(r.name().getBytes(StandardCharsets.UTF_8)));
            }
            out("BROWSED " + rows.size() + " " + names);
            break;
          }
        case "fetch":
          {
            byte[] bytes =
                MeshTorrentMetadataFetcher.fetch(
                    transport, identity, HEX.parseHex(p[1]), HEX.parseHex(p[2]), 15_000);
            out(
                "FETCHED "
                    + (bytes == null ? "NONE -" : bytes.length + " " + HEX.formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))));
            break;
          }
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

  /** Send one signed search and wait for the verified answer (all chunks), as a FrostWire client. */
  private static void search(Transport transport, IdentityKeys identity, byte[] target, String keywords)
      throws Exception {
    byte[] nonce = new byte[32];
    new SecureRandom().nextBytes(nonce);
    long ts = System.currentTimeMillis() / 1000L;
    RemoteSearchRequest unsigned =
        RemoteSearchRequest.builder()
            .keywords(keywords)
            .limit(25)
            .nonce(nonce)
            .ttl(1)
            .requesterPub(identity.ed25519PubRaw())
            .timestamp(ts)
            .signature(new byte[64])
            .build();
    Signature signer = IdentityKeys.softwareSignature("Ed25519");
    signer.initSign(identity.ed25519().getPrivate());
    signer.update(unsigned.canonicalBytes());
    RemoteSearchRequest request =
        RemoteSearchRequest.builder()
            .keywords(keywords)
            .limit(25)
            .nonce(nonce)
            .ttl(1)
            .requesterPub(identity.ed25519PubRaw())
            .timestamp(ts)
            .signature(signer.sign())
            .build();
    LinkedBlockingQueue<RemoteSearchResponse> got = new LinkedBlockingQueue<>();
    DistributedSearchTransport.PayloadListener listener =
        new DistributedSearchTransport.PayloadListener() {
          @Override
          public void onPayload(byte[] src, byte[] payload, long ms) {}

          @Override
          public void onPayload(byte[] src, byte[] payload, long ms, int protocol) {
            if (protocol != MeshProtocolId.SEARCH) return;
            RemoteSearchResponse r = SearchPayloadCodec.decodeResponse(payload);
            if (r != null && Arrays.equals(r.nonce(), nonce)) got.add(r);
          }
        };
    transport.addListener(listener);
    try {
      if (!transport.send(target, MeshProtocolId.SEARCH, SearchPayloadCodec.encodeRequest(request))) {
        out("SEARCHED rows=0 chunks=0 verified=false names=");
        return;
      }
      int rows = 0;
      int chunks = 0;
      boolean verified = true;
      StringBuilder names = new StringBuilder();
      long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(15);
      while (System.nanoTime() < deadline) {
        RemoteSearchResponse r = got.poll(200, TimeUnit.MILLISECONDS);
        if (r == null) continue;
        chunks++;
        verified &= SearchResponseVerifier.verify(r, request, target);
        for (RemoteSearchResponse.Row row : r.rows()) {
          rows++;
          if (names.length() > 0) names.append(',');
          names.append(HEX.formatHex(row.name.getBytes(StandardCharsets.UTF_8)));
        }
        if (r.isFinalChunk()) break;
      }
      out("SEARCHED rows=" + rows + " chunks=" + chunks + " verified=" + (verified && chunks > 0) + " names=" + names);
    } finally {
      transport.removeListener(listener);
    }
  }

  private static void out(String s) {
    synchronized (System.out) {
      System.out.println(s);
      System.out.flush();
    }
  }
}
