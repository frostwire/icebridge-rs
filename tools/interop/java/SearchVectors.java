package com.frostwire.search.relay;

import static com.frostwire.search.relay.AppVectorGen.*;

import com.frostwire.search.relay.icebridge.IceBridgeConfig;
import com.frostwire.search.relay.icebridge.IceBridgeTopology;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Search request and response vectors. */
final class SearchVectors {
  private SearchVectors() {}

  static RemoteSearchRequest request(
      IdentityKeys id, String keywords, int limit, int ttl, byte[] nonce, byte[][] path)
      throws Exception {
    RemoteSearchRequest unsigned =
        RemoteSearchRequest.builder()
            .keywords(keywords)
            .limit(limit)
            .nonce(nonce)
            .ttl(ttl)
            .requesterPub(id.ed25519PubRaw())
            .timestamp(TS)
            .signature(new byte[64])
            .build();
    return RemoteSearchRequest.builder()
        .keywords(keywords)
        .limit(limit)
        .nonce(nonce)
        .ttl(ttl)
        .requesterPub(id.ed25519PubRaw())
        .path(path)
        .timestamp(TS)
        .signature(sign(id, unsigned.canonicalBytes()))
        .build();
  }

  static RemoteSearchResponse response(
      IdentityKeys id,
      byte[] nonce,
      int version,
      int chunk,
      boolean fin,
      List<RemoteSearchResponse.Row> rows)
      throws Exception {
    RemoteSearchResponse.Builder b =
        RemoteSearchResponse.builder()
            .version(version)
            .nonce(nonce)
            .timestamp(TS + 1)
            .chunkIndex(chunk)
            .finalChunk(fin);
    for (RemoteSearchResponse.Row r : rows) {
      b.addRow(
          r.infoHash,
          r.name,
          r.sizeBytes,
          r.fileCount,
          r.publisherEd25519Pub,
          r.publisherNodeId,
          r.matchedFile,
          r.seederEndpoints,
          r.publicCatalog);
    }
    RemoteSearchResponse unsigned = b.signature(new byte[64]).build();
    return b.signature(sign(id, unsigned.canonicalBytes())).build();
  }

  static RemoteSearchResponse.Row row(int n, boolean full) {
    return new RemoteSearchResponse.Row(
        fill(20, n),
        full ? "Ubuntu 26.04 <desktop> & \"live\" 'iso' = ünïcode ☃ 😀" : "plain name " + n,
        full ? 6_000_000_000L + n : 1000L * n,
        full ? 3 : n,
        fill(32, 0x40 + n),
        full ? fill(20, 0x70 + n) : null,
        full ? "dir/file name.iso" : null,
        full ? List.of("10.0.0.1:6881", "[2001:db8::1]:51413", "example.org:6881") : null,
        full);
  }

  /** The hops a forwarded search may still travel, with the limits both apps set at startup. */
  static List<Map<String, Object>> remainingTtl() {
    IceBridgeTopology topology = IceBridgeTopology.get();
    topology.applyForRole(IceBridgeConfig.Role.BOTH);
    List<Map<String, Object>> cases = new ArrayList<>();
    for (int hops = -1; hops <= 9; hops++) {
      for (int requested = -1; requested <= 8; requested++) {
        cases.add(
            obj(
                "hops", hops,
                "requested", requested,
                "remaining", topology.clampRemainingTtl(hops, requested)));
      }
    }
    return cases;
  }

  static Map<String, Object> generate() throws Exception {
    IdentityKeys a = IdentityKeys.fromSeed(seed(1));
    IdentityKeys b = IdentityKeys.fromSeed(seed(2));
    byte[] nonce = fill(32, 9);
    Map<String, Object> top = new LinkedHashMap<>();
    top.put("area", "app_search");
    top.put("requester_seed", hex(seed(1)));
    top.put("responder_seed", hex(seed(2)));

    IceBridgeTopology topology = IceBridgeTopology.get();
    topology.applyForRole(IceBridgeConfig.Role.FORWARDER);
    top.put("forwarder_search_peer_fanout", topology.searchPeerFanout());
    top.put("remaining_ttl", remainingTtl());

    // ---- requests: a signed request, forwarded copies, and a long keyword string ----
    List<Map<String, Object>> requests = new ArrayList<>();
    RemoteSearchRequest r0 = request(a, "ubuntu iso", 25, 3, nonce, new byte[0][]);
    RemoteSearchRequest r1 = r0.withNextHop(b.ed25519PubRaw(), 2);
    byte[] third = fill(32, 0x33);
    RemoteSearchRequest r2 = r1.withNextHop(third, 1);
    RemoteSearchRequest r3 = request(a, "a&b <c> = 'd' \"e\" ünï ☃ 😀", 100, 8, fill(32, 5), new byte[0][]);
    RemoteSearchRequest r4 = request(a, "", 1, 0, fill(32, 6), new byte[0][]);
    for (RemoteSearchRequest r : List.of(r0, r1, r2, r3, r4)) {
      byte[] json = SearchPayloadCodec.encodeRequest(r);
      requests.add(
          obj(
              "json", new String(json, StandardCharsets.UTF_8),
              "canonical", hex(r.canonicalBytes()),
              "keywords", r.keywords(),
              "ttl", r.ttl(),
              "max_ttl", r.maxTtl(),
              "path", Arrays.stream(r.path()).map(AppVectorGen::hex).toList()));
    }
    top.put("requests", requests);

    // ---- request decode cases, as Java judges them ----
    Map<String, Object> base = r1.toBencodeableMap();
    List<Map<String, Object>> rd = new ArrayList<>();
    java.util.function.Function<byte[], RemoteSearchRequest> dec = SearchPayloadCodec::decodeRequest;
    java.util.function.Function<RemoteSearchRequest, byte[]> enc = SearchPayloadCodec::encodeRequest;
    java.util.function.Function<RemoteSearchRequest, byte[]> can = RemoteSearchRequest::canonicalBytes;
    rd.add(decodeCase("valid", WIRE.toJson(base), dec, enc, can));
    rd.add(decodeCase("empty", "", dec, enc, can));
    rd.add(decodeCase("not json", "not json", dec, enc, can));
    rd.add(decodeCase("array", "[]", dec, enc, can));
    rd.add(decodeCase("trailing", WIRE.toJson(base) + " x", dec, enc, can));
    String[] drop = {"v", "k", "lim", "nonce", "ttl", "maxTtl", "pub", "path", "ts", "sig"};
    for (String k : drop) rd.add(decodeCase("missing " + k, mutate(base, k, null), dec, enc, can));
    rd.add(decodeCase("version 2", mutate(base, "v", 2), dec, enc, can));
    rd.add(decodeCase("version 3.5", mutate(base, "v", 3.5), dec, enc, can));
    rd.add(decodeCase("limit 0", mutate(base, "lim", 0), dec, enc, can));
    rd.add(decodeCase("limit 101", mutate(base, "lim", 101), dec, enc, can));
    rd.add(decodeCase("limit 100", mutate(base, "lim", 100), dec, enc, can));
    rd.add(decodeCase("limit float", mutate(base, "lim", 5.5), dec, enc, can));
    rd.add(decodeCase("limit as string", mutate(base, "lim", "5"), dec, enc, can));
    rd.add(decodeCase("limit huge", mutate(base, "lim", 4294967296L), dec, enc, can));
    rd.add(decodeCase("ttl negative", mutate(base, "ttl", -1), dec, enc, can));
    rd.add(decodeCase("ttl 9", mutate(base, "ttl", 9), dec, enc, can));
    rd.add(decodeCase("ttl above budget", mutate(base, "ttl", 3), dec, enc, can));
    rd.add(decodeCase("maxTtl 9", mutate(base, "maxTtl", 9), dec, enc, can));
    rd.add(decodeCase("maxTtl negative", mutate(base, "maxTtl", -1), dec, enc, can));
    rd.add(decodeCase("maxTtl below path", mutate(base, "maxTtl", 0), dec, enc, can));
    rd.add(decodeCase("ts float", mutate(base, "ts", 1.5), dec, enc, can));
    rd.add(decodeCase("ts exponent", mutate(base, "ts", 1.7648064E9), dec, enc, can));
    rd.add(decodeCase("nonce short", mutate(base, "nonce", b64(new byte[31])), dec, enc, can));
    rd.add(decodeCase("nonce padded", mutate(base, "nonce", b64(nonce) + "="), dec, enc, can));
    rd.add(decodeCase("nonce bad base64", mutate(base, "nonce", "!!!"), dec, enc, can));
    rd.add(decodeCase("pub short", mutate(base, "pub", b64(new byte[31])), dec, enc, can));
    rd.add(decodeCase("sig short", mutate(base, "sig", b64(new byte[63])), dec, enc, can));
    rd.add(decodeCase("path not list", mutate(base, "path", "x"), dec, enc, can));
    rd.add(decodeCase("path entry short", mutate(base, "path", List.of(b64(new byte[31]))), dec, enc, can));
    rd.add(decodeCase("path duplicate", mutate(base, "path", List.of(b64(third), b64(third))), dec, enc, can));
    List<String> nine = new ArrayList<>();
    for (int i = 0; i < 9; i++) nine.add(b64(fill(32, i)));
    rd.add(decodeCase("path nine", mutate(base, "path", nine), dec, enc, can));
    rd.add(decodeCase("keywords null", mutate(base, "k", WIRE.fromJson("null", Object.class)), dec, enc, can));
    rd.add(decodeCase("keywords 1024", mutate(base, "k", "x".repeat(1024)), dec, enc, can));
    rd.add(decodeCase("keywords 1025", mutate(base, "k", "x".repeat(1025)), dec, enc, can));
    rd.add(decodeCase("keywords multibyte 1024", mutate(base, "k", "é".repeat(512)), dec, enc, can));
    rd.add(decodeCase("keywords multibyte 1026", mutate(base, "k", "é".repeat(513)), dec, enc, can));
    rd.add(decodeCase("unknown member", mutate(base, "extra", 1), dec, enc, can));
    rd.add(decodeCase("duplicate key", "{\"v\":3,\"v\":3}", dec, enc, can));
    top.put("request_decode", rd);

    // ---- responses ----
    List<Map<String, Object>> responses = new ArrayList<>();
    List<RemoteSearchResponse> list = new ArrayList<>();
    list.add(response(b, nonce, 4, 0, true, List.of()));
    list.add(response(b, nonce, 4, 0, true, List.of(row(1, true), row(2, false))));
    list.add(response(b, nonce, 4, 1, false, List.of(row(3, true))));
    list.add(response(b, nonce, 3, 0, true, List.of(row(1, true))));
    list.add(response(b, nonce, 2, 2, true, List.of(row(4, false))));
    list.add(response(b, fill(7, 1), 4, 127, true, List.of(row(5, true))));
    for (RemoteSearchResponse r : list) {
      responses.add(
          obj(
              "json", new String(SearchPayloadCodec.encodeResponse(r), StandardCharsets.UTF_8),
              "canonical", hex(r.canonicalBytes()),
              "version", r.version(),
              "chunk", r.chunkIndex(),
              "final", r.isFinalChunk(),
              "rows", r.rows().size()));
    }
    top.put("responses", responses);

    Map<String, Object> rbase = list.get(1).toBencodeableMap();
    List<Map<String, Object>> sd = new ArrayList<>();
    java.util.function.Function<byte[], RemoteSearchResponse> rdec = SearchPayloadCodec::decodeResponse;
    java.util.function.Function<RemoteSearchResponse, byte[]> renc = SearchPayloadCodec::encodeResponse;
    java.util.function.Function<RemoteSearchResponse, byte[]> rcan = RemoteSearchResponse::canonicalBytes;
    sd.add(decodeCase("valid", WIRE.toJson(rbase), rdec, renc, rcan));
    sd.add(decodeCase("empty", "", rdec, renc, rcan));
    sd.add(decodeCase("array", "[]", rdec, renc, rcan));
    for (String k : new String[] {"v", "nonce", "ts", "rows", "sig"})
      sd.add(decodeCase("missing " + k, mutate(rbase, k, null), rdec, renc, rcan));
    sd.add(decodeCase("missing chunk", mutate(rbase, "chunk", null), rdec, renc, rcan));
    sd.add(decodeCase("missing final", mutate(rbase, "final", null), rdec, renc, rcan));
    sd.add(decodeCase("chunk 128", mutate(rbase, "chunk", 128), rdec, renc, rcan));
    sd.add(decodeCase("chunk negative", mutate(rbase, "chunk", -1), rdec, renc, rcan));
    sd.add(decodeCase("chunk float", mutate(rbase, "chunk", 1.5), rdec, renc, rcan));
    sd.add(decodeCase("chunk string", mutate(rbase, "chunk", "1"), rdec, renc, rcan));
    sd.add(decodeCase("final number 0", mutate(rbase, "final", 0), rdec, renc, rcan));
    sd.add(decodeCase("final number 1", mutate(rbase, "final", 1), rdec, renc, rcan));
    sd.add(decodeCase("final number 2", mutate(rbase, "final", 2), rdec, renc, rcan));
    sd.add(decodeCase("final string", mutate(rbase, "final", "true"), rdec, renc, rcan));
    sd.add(decodeCase("version 9", mutate(rbase, "v", 9), rdec, renc, rcan));
    sd.add(decodeCase("nonce empty", mutate(rbase, "nonce", ""), rdec, renc, rcan));
    sd.add(decodeCase("nonce 65 bytes", mutate(rbase, "nonce", b64(new byte[65])), rdec, renc, rcan));
    sd.add(decodeCase("nonce 64 bytes", mutate(rbase, "nonce", b64(new byte[64])), rdec, renc, rcan));
    sd.add(decodeCase("sig long", mutate(rbase, "sig", b64(new byte[65])), rdec, renc, rcan));
    sd.add(decodeCase("sig short", mutate(rbase, "sig", b64(new byte[63])), rdec, renc, rcan));
    sd.add(decodeCase("rows not list", mutate(rbase, "rows", "x"), rdec, renc, rcan));
    sd.add(decodeCase("rows null member", mutate(rbase, "rows", List.of(1)), rdec, renc, rcan));
    List<Object> many = new ArrayList<>();
    for (int i = 0; i < 101; i++) many.add(((List<?>) rbase.get("rows")).get(1));
    sd.add(decodeCase("rows 101", mutate(rbase, "rows", many), rdec, renc, rcan));
    many.remove(0);
    sd.add(decodeCase("rows 100", mutate(rbase, "rows", many), rdec, renc, rcan));
    @SuppressWarnings("unchecked")
    Map<String, Object> row0 = (Map<String, Object>) ((List<?>) rbase.get("rows")).get(0);
    String[] rowKeys = {"ih", "n", "s", "fc", "pub", "nid", "mf", "bt", "pc"};
    for (String k : rowKeys) {
      sd.add(decodeCase("row missing " + k, mutate(rbase, "rows", List.of(mutate2(row0, k, null))), rdec, renc, rcan));
    }
    sd.add(decodeCase("row ih short", mutate(rbase, "rows", List.of(mutate2(row0, "ih", "ab"))), rdec, renc, rcan));
    sd.add(decodeCase("row ih bad hex", mutate(rbase, "rows", List.of(mutate2(row0, "ih", "zz".repeat(20)))), rdec, renc, rcan));
    sd.add(decodeCase("row ih uppercase", mutate(rbase, "rows", List.of(mutate2(row0, "ih", hex(fill(20, 1)).toUpperCase()))), rdec, renc, rcan));
    sd.add(decodeCase("row nid short", mutate(rbase, "rows", List.of(mutate2(row0, "nid", "ab"))), rdec, renc, rcan));
    sd.add(decodeCase("row pub short", mutate(rbase, "rows", List.of(mutate2(row0, "pub", b64(new byte[31])))), rdec, renc, rcan));
    sd.add(decodeCase("row pub long", mutate(rbase, "rows", List.of(mutate2(row0, "pub", b64(new byte[40])))), rdec, renc, rcan));
    sd.add(decodeCase("row name 2048", mutate(rbase, "rows", List.of(mutate2(row0, "n", "x".repeat(2048)))), rdec, renc, rcan));
    sd.add(decodeCase("row name 2049", mutate(rbase, "rows", List.of(mutate2(row0, "n", "x".repeat(2049)))), rdec, renc, rcan));
    sd.add(decodeCase("row name astral 1025", mutate(rbase, "rows", List.of(mutate2(row0, "n", "😀".repeat(1025)))), rdec, renc, rcan));
    sd.add(decodeCase("row name astral 1024", mutate(rbase, "rows", List.of(mutate2(row0, "n", "😀".repeat(1024)))), rdec, renc, rcan));
    sd.add(decodeCase("row mf 8192", mutate(rbase, "rows", List.of(mutate2(row0, "mf", "x".repeat(8192)))), rdec, renc, rcan));
    sd.add(decodeCase("row mf 8193", mutate(rbase, "rows", List.of(mutate2(row0, "mf", "x".repeat(8193)))), rdec, renc, rcan));
    sd.add(decodeCase("row size float", mutate(rbase, "rows", List.of(mutate2(row0, "s", 1.5))), rdec, renc, rcan));
    sd.add(decodeCase("row size huge", mutate(rbase, "rows", List.of(mutate2(row0, "s", 9_007_199_254_740_992L))), rdec, renc, rcan));
    sd.add(decodeCase("row fc huge", mutate(rbase, "rows", List.of(mutate2(row0, "fc", 4294967296L))), rdec, renc, rcan));
    List<String> eps = new ArrayList<>();
    for (int i = 0; i < 12; i++) eps.add("h" + i + ":1");
    eps.add(1, "");
    sd.add(decodeCase("row bt twelve with empty", mutate(rbase, "rows", List.of(mutate2(row0, "bt", eps))), rdec, renc, rcan));
    sd.add(decodeCase("row bt long endpoint", mutate(rbase, "rows", List.of(mutate2(row0, "bt", List.of("x".repeat(257), "ok:1")))), rdec, renc, rcan));
    sd.add(decodeCase("row bt not list", mutate(rbase, "rows", List.of(mutate2(row0, "bt", "x"))), rdec, renc, rcan));
    sd.add(decodeCase("row bt non-string", mutate(rbase, "rows", List.of(mutate2(row0, "bt", List.of(1, "ok:1")))), rdec, renc, rcan));
    sd.add(decodeCase("row pc number", mutate(rbase, "rows", List.of(mutate2(row0, "pc", 1))), rdec, renc, rcan));
    sd.add(decodeCase("row pc zero", mutate(rbase, "rows", List.of(mutate2(row0, "pc", 0))), rdec, renc, rcan));
    sd.add(decodeCase("row pc string 1", mutate(rbase, "rows", List.of(mutate2(row0, "pc", "1"))), rdec, renc, rcan));
    sd.add(decodeCase("row pc string TRUE", mutate(rbase, "rows", List.of(mutate2(row0, "pc", "TRUE"))), rdec, renc, rcan));
    sd.add(decodeCase("row pc string no", mutate(rbase, "rows", List.of(mutate2(row0, "pc", "no"))), rdec, renc, rcan));
    top.put("response_decode", sd);

    // ---- signature and verifier cases ----
    List<Map<String, Object>> ver = new ArrayList<>();
    RemoteSearchResponse good = list.get(1);
    long now = TS + 1;
    ver.add(verifyCase("good", good, r0, b, now));
    ver.add(verifyCase("clock skew 300", good, r0, b, now + 300));
    ver.add(verifyCase("clock skew 301", good, r0, b, now + 301));
    ver.add(verifyCase("clock skew -301", good, r0, b, now - 301));
    ver.add(verifyCase("wrong responder", good, r0, a, now));
    ver.add(verifyCase("wrong nonce", good, r4, b, now));
    top.put("verify", ver);
    return top;
  }

  static Map<String, Object> mutate2(Map<String, Object> row, String key, Object value) {
    Map<String, Object> m = new LinkedHashMap<>(row);
    if (value == null) m.remove(key);
    else m.put(key, value);
    return m;
  }

  /** What SearchResponseVerifier.verify says, with the clock fixed by the skew arithmetic. */
  static Map<String, Object> verifyCase(
      String name,
      RemoteSearchResponse r,
      RemoteSearchRequest req,
      IdentityKeys responder,
      long nowSec) {
    // SearchResponseVerifier reads the wall clock; the case records the skew instead, and the
    // generator checks the Java result at the current time where that is meaningful.
    boolean nonceOk = java.util.Arrays.equals(r.nonce(), req.nonce());
    long skew = Math.abs(nowSec - r.timestamp());
    boolean sigOk = false;
    try {
      java.security.Signature v = IdentityKeys.softwareSignature("Ed25519");
      v.initVerify(SearchResponseVerifier.rawEd25519ToPublicKey(responder.ed25519PubRaw()));
      v.update(r.canonicalBytes());
      sigOk = v.verify(r.signature());
    } catch (Exception e) {
      // stays false
    }
    return obj(
        "name", name,
        "response", new String(SearchPayloadCodec.encodeResponse(r), StandardCharsets.UTF_8),
        "request_nonce", hex(req.nonce()),
        "responder", hex(responder.ed25519PubRaw()),
        "now", nowSec,
        "signature_valid", sigOk,
        "nonce_matches", nonceOk,
        "skew", skew,
        "expected", nonceOk && skew <= RemoteSearchRequest.MAX_TIMESTAMP_SKEW_SEC && sigOk);
  }
}
