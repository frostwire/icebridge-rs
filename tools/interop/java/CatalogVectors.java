package com.frostwire.search.relay;

import static com.frostwire.search.relay.AppVectorGen.*;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/** Catalog browse request and manifest page vectors. */
final class CatalogVectors {
  private CatalogVectors() {}

  static RemoteIndexFetcher.RemoteTorrentEntry entry(int i, String name) {
    return new RemoteIndexFetcher.RemoteTorrentEntry(hex(fill(20, i)), name, 1_000_000L * i + 7, i % 50);
  }

  static String sha256hex(String s) throws Exception {
    return hex(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)));
  }

  static List<Map<String, Object>> rowsOf(List<RemoteIndexFetcher.RemoteTorrentEntry> rows) {
    List<Map<String, Object>> out = new ArrayList<>();
    for (RemoteIndexFetcher.RemoteTorrentEntry r : rows)
      out.add(obj("ih", r.infoHashHex(), "n", r.name(), "s", r.sizeBytes(), "fc", r.fileCount()));
    return out;
  }

  static Map<String, Object> generate() throws Exception {
    IdentityKeys a = IdentityKeys.fromSeed(seed(1));
    IdentityKeys b = IdentityKeys.fromSeed(seed(2));
    byte[] nonce = fill(32, 9);
    Map<String, Object> top = new LinkedHashMap<>();
    top.put("area", "app_catalog");
    top.put("requester_seed", hex(seed(1)));
    top.put("owner_seed", hex(seed(2)));

    // ---- browse request ----
    RemoteCatalogBrowseRequest unsigned =
        RemoteCatalogBrowseRequest.builder()
            .requesterPub(a.ed25519PubRaw())
            .targetPub(b.ed25519PubRaw())
            .nonce(nonce)
            .timestamp(TS)
            .signature(new byte[64])
            .build();
    RemoteCatalogBrowseRequest req =
        RemoteCatalogBrowseRequest.builder()
            .requesterPub(a.ed25519PubRaw())
            .targetPub(b.ed25519PubRaw())
            .nonce(nonce)
            .timestamp(TS)
            .signature(sign(a, unsigned.canonicalBytes()))
            .build();
    top.put(
        "request",
        obj(
            "json", new String(SearchPayloadCodec.encodeCatalogBrowseRequest(req), StandardCharsets.UTF_8),
            "canonical", hex(req.canonicalBytes())));
    Map<String, Object> base = req.toBencodeableMap();
    Function<byte[], RemoteCatalogBrowseRequest> dec = SearchPayloadCodec::decodeCatalogBrowseRequest;
    Function<RemoteCatalogBrowseRequest, byte[]> enc = SearchPayloadCodec::encodeCatalogBrowseRequest;
    Function<RemoteCatalogBrowseRequest, byte[]> can = RemoteCatalogBrowseRequest::canonicalBytes;
    List<Map<String, Object>> rd = new ArrayList<>();
    rd.add(decodeCase("valid", WIRE.toJson(base), dec, enc, can));
    rd.add(decodeCase("empty", "", dec, enc, can));
    rd.add(decodeCase("array", "[]", dec, enc, can));
    for (String k : new String[] {"v", "pub", "target", "nonce", "ts", "sig"})
      rd.add(decodeCase("missing " + k, mutate(base, k, null), dec, enc, can));
    rd.add(decodeCase("version 9", mutate(base, "v", 9), dec, enc, can));
    rd.add(decodeCase("version string", mutate(base, "v", "x"), dec, enc, can));
    rd.add(decodeCase("pub short", mutate(base, "pub", b64(new byte[31])), dec, enc, can));
    rd.add(decodeCase("target short", mutate(base, "target", b64(new byte[31])), dec, enc, can));
    rd.add(decodeCase("nonce empty", mutate(base, "nonce", ""), dec, enc, can));
    rd.add(decodeCase("nonce 8 bytes", mutate(base, "nonce", b64(fill(8, 1))), dec, enc, can));
    rd.add(decodeCase("nonce 100 bytes", mutate(base, "nonce", b64(fill(100, 1))), dec, enc, can));
    rd.add(decodeCase("sig short", mutate(base, "sig", b64(new byte[63])), dec, enc, can));
    rd.add(decodeCase("ts float", mutate(base, "ts", 1.9), dec, enc, can));
    rd.add(decodeCase("ts string", mutate(base, "ts", "5"), dec, enc, can));
    top.put("request_decode", rd);

    // ---- names ----
    List<Map<String, Object>> names = new ArrayList<>();
    for (String n : new String[] {"short", "x".repeat(180), "x".repeat(181), "x".repeat(400), "a" + "😀".repeat(90), "é".repeat(181)})
      names.add(obj("name", n, "catalog_name", CatalogManifestPages.catalogName(n)));
    top.put("names", names);

    // ---- small catalog: one page, signed ----
    String pubB64 = b64(b.ed25519PubRaw());
    List<RemoteIndexFetcher.RemoteTorrentEntry> small = new ArrayList<>();
    small.add(entry(1, "Ubuntu <desktop> & \"live\" 'iso' = ünï ☃ 😀"));
    small.add(entry(2, "plain"));
    small.add(entry(3, CatalogManifestPages.catalogName("y".repeat(300))));
    top.put("small", pageCase(b, pubB64, small, nonce));
    top.put("empty", pageCase(b, pubB64, List.of(), nonce));

    // ---- large catalog: several pages ----
    List<RemoteIndexFetcher.RemoteTorrentEntry> large = new ArrayList<>();
    for (int i = 0; i < 100; i++) large.add(entry(i, CatalogManifestPages.catalogName("Name " + i + " " + "w".repeat(150 + i % 40))));
    List<List<RemoteIndexFetcher.RemoteTorrentEntry>> pages = CatalogManifestPages.paginate(pubB64, TS, large);
    List<Map<String, Object>> pageInfo = new ArrayList<>();
    List<byte[]> jsons = new ArrayList<>();
    for (int p = 0; p < pages.size(); p++) {
      byte[] canonical = CatalogManifestPages.canonicalBytes(pubB64, TS, pages.get(p), nonce, p, pages.size());
      byte[] json = CatalogManifestPages.buildJson(pubB64, TS, pages.get(p), nonce, p, pages.size(), sign(b, canonical));
      jsons.add(json);
      pageInfo.add(obj("rows", pages.get(p).size(), "bytes", json.length, "sha256", sha256hex(new String(json, StandardCharsets.UTF_8)), "canonical", hex(canonical)));
    }
    top.put("large", obj("entries", 100, "pages", pageInfo));
    // an oversized single row cannot fit and is dropped
    List<RemoteIndexFetcher.RemoteTorrentEntry> huge = new ArrayList<>();
    huge.add(entry(1, "ok"));
    huge.add(new RemoteIndexFetcher.RemoteTorrentEntry(hex(fill(20, 2)), "z".repeat(70000), 1, 1));
    huge.add(entry(3, "after"));
    List<List<RemoteIndexFetcher.RemoteTorrentEntry>> hp = CatalogManifestPages.paginate(pubB64, TS, huge);
    top.put("oversized", obj("pages", hp.stream().map(List::size).toList()));
    // more than 64 pages: capped
    List<RemoteIndexFetcher.RemoteTorrentEntry> many = new ArrayList<>();
    for (int i = 0; i < 20000; i++) many.add(entry(i, "q".repeat(170)));
    List<List<RemoteIndexFetcher.RemoteTorrentEntry>> mp = CatalogManifestPages.paginate(pubB64, TS, many);
    top.put("capped", obj("pages", mp.size(), "rows_in_first", mp.get(0).size()));

    // ---- unpaged v1 manifest ----
    byte[] v1canon = RemoteIndexFetcher.manifestCanonicalBytes(1, pubB64, TS, small);
    byte[] v1 = RemoteIndexFetcher.buildManifestJson(1, pubB64, TS, small, sign(b, v1canon));
    top.put("v1", obj("json", new String(v1, StandardCharsets.UTF_8), "canonical", hex(v1canon)));

    // ---- decode and verify, as the browser judges it ----
    List<Map<String, Object>> dv = new ArrayList<>();
    String good = (String) ((Map<?, ?>) top.get("small")).get("json");
    Map<String, Object> g = parse(good);
    dv.add(verifyCase("good", good, List.of(nonce), b));
    dv.add(verifyCase("second expected nonce", good, List.of(fill(32, 77), nonce), b));
    dv.add(verifyCase("wrong nonce", good, List.of(fill(32, 77)), b));
    dv.add(verifyCase("wrong peer", good, List.of(nonce), a));
    dv.add(verifyCase("empty", "", List.of(nonce), b));
    dv.add(verifyCase("not json", "nope", List.of(nonce), b));
    dv.add(verifyCase("array", "[]", List.of(nonce), b));
    dv.add(verifyCase("v1 unpaged", new String(v1, StandardCharsets.UTF_8), List.of(nonce), b));
    for (String k : new String[] {"v", "pub", "ts", "sig", "nonce", "page", "pages", "rows"})
      dv.add(verifyCase("missing " + k, mutate(g, k, null), List.of(nonce), b));
    dv.add(verifyCase("page 1 of 1", mutate(g, "page", 1), List.of(nonce), b));
    dv.add(verifyCase("pages 0", mutate(g, "pages", 0), List.of(nonce), b));
    dv.add(verifyCase("pages 65", mutate(g, "pages", 65), List.of(nonce), b));
    dv.add(verifyCase("page negative", mutate(g, "page", -1), List.of(nonce), b));
    dv.add(verifyCase("version 3", mutate(g, "v", 3), List.of(nonce), b));
    dv.add(verifyCase("version string", mutate(g, "v", "2"), List.of(nonce), b));
    dv.add(verifyCase("ts as string", mutate(g, "ts", "1764806400"), List.of(nonce), b));
    dv.add(verifyCase("sig short", mutate(g, "sig", b64(new byte[10])), List.of(nonce), b));
    dv.add(verifyCase("nonce unpadded", mutate(g, "nonce", b64(nonce)), List.of(nonce), b));
    dv.add(verifyCase("nonce non-string", mutate(g, "nonce", 5), List.of(nonce), b));
    dv.add(verifyCase("pub other key", mutate(g, "pub", b64(a.ed25519PubRaw())), List.of(nonce), b));
    dv.add(verifyCase("rows null", mutate(g, "rows", "x"), List.of(nonce), b));
    List<Object> rowsEdit = new ArrayList<>((List<?>) g.get("rows"));
    @SuppressWarnings("unchecked")
    Map<String, Object> r0 = new LinkedHashMap<>((Map<String, Object>) rowsEdit.get(0));
    r0.put("n", "tampered");
    rowsEdit.set(0, r0);
    dv.add(verifyCase("tampered row", mutate(g, "rows", rowsEdit), List.of(nonce), b));
    List<Object> bad = new ArrayList<>((List<?>) g.get("rows"));
    bad.set(1, 5);
    dv.add(verifyCase("row not object", mutate(g, "rows", bad), List.of(nonce), b));
    Map<String, Object> r1 = new LinkedHashMap<>((Map<String, Object>) ((List<?>) g.get("rows")).get(1));
    r1.remove("fc");
    List<Object> missing = new ArrayList<>((List<?>) g.get("rows"));
    missing.set(1, r1);
    dv.add(verifyCase("row missing fc", mutate(g, "rows", missing), List.of(nonce), b));
    dv.add(verifyCase("101 rows", manyRows(g, 101, b, nonce), List.of(nonce), b));
    dv.add(verifyCase("100 rows", manyRows(g, 100, b, nonce), List.of(nonce), b));
    for (int p = 0; p < jsons.size(); p++)
      dv.add(verifyCase("large page " + p, new String(jsons.get(p), StandardCharsets.UTF_8), List.of(nonce), b));
    top.put("verify", dv);
    return top;
  }

  /** A signed single page of `n` rows built the way a responder would. */
  static String manyRows(Map<String, Object> g, int n, IdentityKeys owner, byte[] nonce) throws Exception {
    List<RemoteIndexFetcher.RemoteTorrentEntry> rows = new ArrayList<>();
    for (int i = 0; i < n; i++) rows.add(entry(i, "r" + i));
    String pub = b64(owner.ed25519PubRaw());
    byte[] canonical = CatalogManifestPages.canonicalBytes(pub, TS, rows, nonce, 0, 1);
    return new String(CatalogManifestPages.buildJson(pub, TS, rows, nonce, 0, 1, sign(owner, canonical)), StandardCharsets.UTF_8);
  }

  static Map<String, Object> pageCase(IdentityKeys owner, String pubB64, List<RemoteIndexFetcher.RemoteTorrentEntry> rows, byte[] nonce) throws Exception {
    List<List<RemoteIndexFetcher.RemoteTorrentEntry>> pages = CatalogManifestPages.paginate(pubB64, TS, rows);
    byte[] canonical = CatalogManifestPages.canonicalBytes(pubB64, TS, pages.get(0), nonce, 0, pages.size());
    byte[] json = CatalogManifestPages.buildJson(pubB64, TS, pages.get(0), nonce, 0, pages.size(), sign(owner, canonical));
    return obj(
        "rows", rowsOf(rows),
        "pages", pages.size(),
        "canonical", hex(canonical),
        "json", new String(json, StandardCharsets.UTF_8));
  }

  static Map<String, Object> verifyCase(String name, String payload, List<byte[]> nonces, IdentityKeys peer) {
    CatalogBrowser.Page page =
        CatalogBrowser.decodeAndVerifyManifest(payload.getBytes(StandardCharsets.UTF_8), nonces, peer.ed25519PubRaw());
    Map<String, Object> m =
        obj(
            "name", name,
            "payload", payload.length() > 3000 ? null : payload,
            "payload_len", payload.length(),
            "nonces", nonces.stream().map(AppVectorGen::hex).toList(),
            "peer", hex(peer.ed25519PubRaw()),
            "valid", page != null);
    if (page != null) {
      m.put("page", page.page);
      m.put("pages", page.pages);
      m.put("rows", rowsOf(page.entries));
    }
    return m;
  }
}
