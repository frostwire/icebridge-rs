package com.frostwire.search.relay;

import static com.frostwire.search.relay.AppVectorGen.*;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/** Torrent metadata request and chunk vectors. */
final class MetadataVectors {
  private MetadataVectors() {}

  static TorrentMetadataResponse sign(IdentityKeys id, TorrentMetadataResponse u) throws Exception {
    return TorrentMetadataResponse.builder()
        .version(u.version())
        .nonce(u.nonce())
        .infoHash(u.infoHash())
        .payloadDigest(u.payloadDigest())
        .chunkIndex(u.chunkIndex())
        .finalChunk(u.isFinalChunk())
        .timestamp(u.timestamp())
        .data(u.data())
        .error(u.error())
        .signature(AppVectorGen.sign(id, u.canonicalBytes()))
        .build();
  }

  static byte[] torrent(int n) {
    byte[] b = new byte[n];
    for (int i = 0; i < n; i++) b[i] = (byte) (i * 7 + 3);
    return b;
  }

  static Map<String, Object> generate() throws Exception {
    IdentityKeys a = IdentityKeys.fromSeed(seed(1));
    IdentityKeys h = IdentityKeys.fromSeed(seed(3));
    byte[] nonce = fill(32, 9);
    byte[] ih = fill(20, 4);
    Map<String, Object> top = new LinkedHashMap<>();
    top.put("area", "app_metadata");
    top.put("requester_seed", hex(seed(1)));
    top.put("holder_seed", hex(seed(3)));

    // ---- requests ----
    List<Map<String, Object>> reqs = new ArrayList<>();
    for (byte[] have : new byte[][] {null, new byte[] {5, 0, (byte) 0x80}, new byte[74]}) {
      TorrentMetadataRequest u =
          TorrentMetadataRequest.builder().infoHash(ih).nonce(nonce).requesterPub(a.ed25519PubRaw()).timestamp(TS).signature(new byte[64]).have(have).build();
      TorrentMetadataRequest r =
          TorrentMetadataRequest.builder().infoHash(ih).nonce(nonce).requesterPub(a.ed25519PubRaw()).timestamp(TS).signature(AppVectorGen.sign(a, u.canonicalBytes())).have(have).build();
      reqs.add(
          obj(
              "json", new String(SearchPayloadCodec.encodeTorrentMetadataRequest(r), StandardCharsets.UTF_8),
              "canonical", hex(r.canonicalBytes()),
              "has_chunks", java.util.stream.IntStream.range(0, 30).filter(r::hasChunk).boxed().toList()));
    }
    top.put("requests", reqs);
    TorrentMetadataRequest sample =
        TorrentMetadataRequest.builder().infoHash(ih).nonce(nonce).requesterPub(a.ed25519PubRaw()).timestamp(TS).signature(new byte[64]).have(new byte[] {1}).build();
    Map<String, Object> base = sample.toBencodeableMap();
    Function<byte[], TorrentMetadataRequest> dec = SearchPayloadCodec::decodeTorrentMetadataRequest;
    Function<TorrentMetadataRequest, byte[]> enc = SearchPayloadCodec::encodeTorrentMetadataRequest;
    Function<TorrentMetadataRequest, byte[]> can = TorrentMetadataRequest::canonicalBytes;
    List<Map<String, Object>> rd = new ArrayList<>();
    rd.add(decodeCase("valid", WIRE.toJson(base), dec, enc, can));
    rd.add(decodeCase("empty", "", dec, enc, can));
    rd.add(decodeCase("array", "[]", dec, enc, can));
    for (String k : new String[] {"v", "ih", "nonce", "pub", "ts", "sig", "have"})
      rd.add(decodeCase("missing " + k, mutate(base, k, null), dec, enc, can));
    rd.add(decodeCase("version 9", mutate(base, "v", 9), dec, enc, can));
    rd.add(decodeCase("version float", mutate(base, "v", 1.9), dec, enc, can));
    rd.add(decodeCase("ih short", mutate(base, "ih", "ab"), dec, enc, can));
    rd.add(decodeCase("ih upper", mutate(base, "ih", hex(ih).toUpperCase()), dec, enc, can));
    rd.add(decodeCase("ih bad hex", mutate(base, "ih", "zz".repeat(20)), dec, enc, can));
    rd.add(decodeCase("nonce empty", mutate(base, "nonce", ""), dec, enc, can));
    rd.add(decodeCase("nonce 200 bytes", mutate(base, "nonce", b64(fill(200, 1))), dec, enc, can));
    rd.add(decodeCase("pub short", mutate(base, "pub", b64(new byte[31])), dec, enc, can));
    rd.add(decodeCase("sig long", mutate(base, "sig", b64(new byte[65])), dec, enc, can));
    rd.add(decodeCase("have 74", mutate(base, "have", b64(new byte[74])), dec, enc, can));
    rd.add(decodeCase("have 75", mutate(base, "have", b64(new byte[75])), dec, enc, can));
    rd.add(decodeCase("have empty", mutate(base, "have", ""), dec, enc, can));
    rd.add(decodeCase("have number", mutate(base, "have", 5), dec, enc, can));
    rd.add(decodeCase("ts float", mutate(base, "ts", 7.8), dec, enc, can));
    top.put("request_decode", rd);

    // ---- chunks ----
    List<Map<String, Object>> chunks = new ArrayList<>();
    List<TorrentMetadataResponse> all = new ArrayList<>();
    for (int size : new int[] {1, 448, 449, 1000, 2000}) {
      for (TorrentMetadataResponse c : TorrentMetadataResponse.buildChunks(nonce, ih, TS, torrent(size))) all.add(sign(h, c));
    }
    all.add(sign(h, TorrentMetadataResponse.buildError(nonce, ih, TS, TorrentMetadataResponse.ERR_NOT_FOUND)));
    all.add(sign(h, TorrentMetadataResponse.buildError(fill(5, 1), ih, TS + 9, TorrentMetadataResponse.ERR_TOO_LARGE)));
    for (TorrentMetadataResponse c : all) {
      chunks.add(
          obj(
              "json", new String(SearchPayloadCodec.encodeTorrentMetadataResponse(c), StandardCharsets.UTF_8),
              "canonical", hex(c.canonicalBytes()),
              "chunk", c.chunkIndex(),
              "final", c.isFinalChunk(),
              "error", c.error()));
    }
    top.put("chunks", chunks);
    top.put(
        "restamp",
        obj(
            "json",
            new String(SearchPayloadCodec.encodeTorrentMetadataResponse(all.get(0).withNonceTimestamp(fill(32, 70), TS + 500)), StandardCharsets.UTF_8)));

    TorrentMetadataResponse sample0 = all.get(3); // a data chunk of the 449-byte torrent
    Map<String, Object> cbase = sample0.toBencodeableMap();
    Function<byte[], TorrentMetadataResponse> cdec = SearchPayloadCodec::decodeTorrentMetadataResponse;
    Function<TorrentMetadataResponse, byte[]> cenc = SearchPayloadCodec::encodeTorrentMetadataResponse;
    Function<TorrentMetadataResponse, byte[]> ccan = TorrentMetadataResponse::canonicalBytes;
    List<Map<String, Object>> cd = new ArrayList<>();
    cd.add(decodeCase("valid", WIRE.toJson(cbase), cdec, cenc, ccan));
    cd.add(decodeCase("empty", "", cdec, cenc, ccan));
    cd.add(decodeCase("array", "[]", cdec, cenc, ccan));
    for (String k : new String[] {"v", "nonce", "ih", "pd", "ci", "fin", "ts", "sig", "data"})
      cd.add(decodeCase("missing " + k, mutate(cbase, k, null), cdec, cenc, ccan));
    cd.add(decodeCase("version 2", mutate(cbase, "v", 2), cdec, cenc, ccan));
    cd.add(decodeCase("version 3.0", mutate(cbase, "v", 3.0), cdec, cenc, ccan));
    cd.add(decodeCase("ci 585", mutate(cbase, "ci", 585), cdec, cenc, ccan));
    cd.add(decodeCase("ci 586", mutate(cbase, "ci", 586), cdec, cenc, ccan));
    cd.add(decodeCase("ci negative", mutate(cbase, "ci", -1), cdec, cenc, ccan));
    cd.add(decodeCase("ci float", mutate(cbase, "ci", 1.5), cdec, cenc, ccan));
    cd.add(decodeCase("ci string", mutate(cbase, "ci", "1"), cdec, cenc, ccan));
    cd.add(decodeCase("fin number 1", mutate(cbase, "fin", 1), cdec, cenc, ccan));
    cd.add(decodeCase("fin number 2", mutate(cbase, "fin", 2), cdec, cenc, ccan));
    cd.add(decodeCase("fin string", mutate(cbase, "fin", "true"), cdec, cenc, ccan));
    cd.add(decodeCase("ih short", mutate(cbase, "ih", "ab"), cdec, cenc, ccan));
    cd.add(decodeCase("pd short", mutate(cbase, "pd", b64(new byte[31])), cdec, cenc, ccan));
    cd.add(decodeCase("pd long text", mutate(cbase, "pd", b64(new byte[40])), cdec, cenc, ccan));
    cd.add(decodeCase("nonce 64 bytes", mutate(cbase, "nonce", b64(new byte[64])), cdec, cenc, ccan));
    cd.add(decodeCase("nonce 65 bytes", mutate(cbase, "nonce", b64(new byte[65])), cdec, cenc, ccan));
    cd.add(decodeCase("nonce empty", mutate(cbase, "nonce", ""), cdec, cenc, ccan));
    cd.add(decodeCase("sig short", mutate(cbase, "sig", b64(new byte[63])), cdec, cenc, ccan));
    cd.add(decodeCase("data empty", mutate(cbase, "data", ""), cdec, cenc, ccan));
    cd.add(decodeCase("data 448", mutate(cbase, "data", b64(new byte[448])), cdec, cenc, ccan));
    cd.add(decodeCase("data 449", mutate(cbase, "data", b64(new byte[449])), cdec, cenc, ccan));
    cd.add(decodeCase("data number", mutate(cbase, "data", 5), cdec, cenc, ccan));
    cd.add(decodeCase("data and err", mutate(cbase, "err", "NOT_FOUND"), cdec, cenc, ccan));
    Map<String, Object> noData = new LinkedHashMap<>(cbase);
    noData.remove("data");
    cd.add(decodeCase("neither data nor err", WIRE.toJson(noData), cdec, cenc, ccan));
    noData.put("err", "NOT_FOUND");
    cd.add(decodeCase("err only", WIRE.toJson(noData), cdec, cenc, ccan));
    noData.put("err", 7);
    cd.add(decodeCase("err number", WIRE.toJson(noData), cdec, cenc, ccan));
    noData.put("err", "x".repeat(500));
    cd.add(decodeCase("err long", WIRE.toJson(noData), cdec, cenc, ccan));
    TorrentMetadataResponse errChunk = all.get(all.size() - 1);
    Map<String, Object> ebase = errChunk.toBencodeableMap();
    cd.add(decodeCase("error valid", WIRE.toJson(ebase), cdec, cenc, ccan));
    cd.add(decodeCase("error unknown code", mutate(ebase, "err", "NOPE"), cdec, cenc, ccan));
    cd.add(decodeCase("error other known code", mutate(ebase, "err", "NOT_FOUND"), cdec, cenc, ccan));
    cd.add(decodeCase("error index 1", mutate(ebase, "ci", 1), cdec, cenc, ccan));
    cd.add(decodeCase("error not final", mutate(ebase, "fin", false), cdec, cenc, ccan));
    cd.add(decodeCase("error wrong digest", mutate(ebase, "pd", b64(fill(32, 1))), cdec, cenc, ccan));
    top.put("chunk_decode", cd);

    // ---- assembly ----
    List<Map<String, Object>> asm = new ArrayList<>();
    byte[] full = torrent(2000);
    List<TorrentMetadataResponse> good = new ArrayList<>();
    for (TorrentMetadataResponse c : TorrentMetadataResponse.buildChunks(nonce, ih, TS, full)) good.add(sign(h, c));
    asm.add(assembleCase("complete", good, full));
    asm.add(assembleCase("missing middle", dropAt(good, 1), full));
    asm.add(assembleCase("missing last", good.subList(0, good.size() - 1), full));
    asm.add(assembleCase("reordered", swap(good, 0, 1), full));
    asm.add(assembleCase("single chunk", List.of(good.get(0)), full));
    asm.add(assembleCase("empty", List.of(), full));
    List<TorrentMetadataResponse> wrongNonce = new ArrayList<>(good);
    wrongNonce.set(1, good.get(1).withNonceTimestamp(fill(32, 70), TS));
    asm.add(assembleCase("mixed nonce", wrongNonce, full));
    List<TorrentMetadataResponse> other = new ArrayList<>(good);
    other.set(0, TorrentMetadataResponse.buildChunks(nonce, ih, TS, torrent(1999)).get(0));
    asm.add(assembleCase("mixed digest", other, full));
    List<TorrentMetadataResponse> withErr = new ArrayList<>(good);
    withErr.add(sign(h, TorrentMetadataResponse.buildError(nonce, ih, TS, "NOT_FOUND")));
    asm.add(assembleCase("error appended", withErr, full));
    byte[] max = torrent(256 * 1024);
    List<TorrentMetadataResponse> maxChunks = new ArrayList<>();
    for (TorrentMetadataResponse c : TorrentMetadataResponse.buildChunks(nonce, ih, TS, max)) maxChunks.add(c);
    asm.add(assembleCase("maximum size", maxChunks, max));
    top.put("assemble", asm);
    top.put("max_chunks", TorrentMetadataResponse.MAX_CHUNKS);
    top.put("build_over_budget", overBudget());
    return top;
  }

  static boolean overBudget() {
    try {
      TorrentMetadataResponse.buildChunks(fill(32, 1), fill(20, 1), 1, new byte[256 * 1024 + 1]);
      return false;
    } catch (IllegalArgumentException e) {
      return true;
    }
  }

  static List<TorrentMetadataResponse> dropAt(List<TorrentMetadataResponse> l, int i) {
    List<TorrentMetadataResponse> c = new ArrayList<>(l);
    c.remove(i);
    return c;
  }

  static List<TorrentMetadataResponse> swap(List<TorrentMetadataResponse> l, int i, int j) {
    List<TorrentMetadataResponse> c = new ArrayList<>(l);
    TorrentMetadataResponse t = c.get(i);
    c.set(i, c.get(j));
    c.set(j, t);
    return c;
  }

  static Map<String, Object> assembleCase(String name, List<TorrentMetadataResponse> chunks, byte[] full) throws Exception {
    byte[] out = TorrentMetadataResponse.assemble(chunks);
    List<String> json = new ArrayList<>();
    for (TorrentMetadataResponse c : chunks) json.add(new String(SearchPayloadCodec.encodeTorrentMetadataResponse(c), StandardCharsets.UTF_8));
    return obj(
        "name", name,
        "chunks", json.size() > 8 ? null : json,
        "chunk_count", json.size(),
        "ok", out != null,
        "bytes", out == null ? null : out.length,
        "sha256", out == null ? null : hex(MessageDigest.getInstance("SHA-256").digest(out)));
  }
}
