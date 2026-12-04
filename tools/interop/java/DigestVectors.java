package com.frostwire.search.relay;

import static com.frostwire.search.relay.AppVectorGen.*;

import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Index digest vectors: the text folding table, tokenization, bloom bits and routing. */
final class DigestVectors {
  private DigestVectors() {}

  static Map<String, Object> generate() throws Exception {
    Map<String, Object> top = new LinkedHashMap<>();
    top.put("area", "app_digest");

    // The per-character effect of Normalizer NFD + stripping \p{M} + lower-casing, over every
    // code point: a letter or digit it becomes, or nothing (a mark, skipped without ending a
    // token). Any other character ends a token.
    List<List<Object>> map = new ArrayList<>();
    List<List<Object>> ignore = new ArrayList<>();
    int rangeStart = -1;
    int prev = -2;
    for (int cp = 0; cp <= 0x10FFFF; cp++) {
      if (cp >= 0xD800 && cp < 0xE000) continue;
      String s = new String(Character.toChars(cp));
      String o =
          Normalizer.normalize(s, Normalizer.Form.NFD)
              .replaceAll("\\p{M}+", "")
              .toLowerCase(java.util.Locale.ROOT);
      if (cp >= 0x80 && o.matches("[a-z0-9]+")) {
        if (o.length() != 1) throw new IllegalStateException("multi-character fold " + cp);
        map.add(List.of(cp, o));
      }
      if (o.isEmpty()) {
        if (cp != prev + 1) {
          if (rangeStart >= 0) ignore.add(List.of(rangeStart, prev));
          rangeStart = cp;
        }
        prev = cp;
      }
    }
    ignore.add(List.of(rangeStart, prev));
    top.put("fold_map", map);
    top.put("fold_ignore", ignore);

    // Tokenization: short texts are recorded verbatim, long ones by a recipe.
    List<Map<String, Object>> tok = new ArrayList<>();
    String[] texts = {
      "",
      "Ubuntu 26.04 Desktop amd64",
      "The quick brown fox, the lazy dog",
      "Beyonc\u00e9 \u2014 Lemonade (2016) [FLAC] 1080p x264",
      "\u00fcn\u00ef\u00f6d\u00e9 \u00c0\u00c9\u00ce\u00d5\u00dc \u00f1and\u00fa Stra\u00dfe \u0130stanbul \u00c5land \u212aELVIN",
      "na\u00efve caf\u00e9 fa\u00e7ade cr\u00e8me br\u00fbl\u00e9e",
      "a ab abc abcd 12 123 1234 mp3 m4a mkv 720 2160 hdr",
      "snake_case-and.dots/and\\slashes (parens) 'quotes'",
      "\u65e5\u672c\u8a9e \u30c6\u30b9\u30c8 and some ascii",
      "\ud83d\ude00 emoji\ud83c\udf89party 2024",
      "e\u0301lan combining marks a\u0300b\u0301c\u0302",
      "foo\u0301bar",
      "\u0301leading mark and trailing\u0301",
      "MiXeD CaSe TOKENS Repeat repeat REPEAT",
      "abc".repeat(5461) + "!" + "tail", // 16383 chars then more
      "x".repeat(20000),
      "word ".repeat(5000),
      String.join(" ", java.util.stream.IntStream.range(0, 3000).mapToObj(i -> "t" + i + "x").toList()),
    };
    for (String t : texts) {
      List<String> tokens = IndexDigest.tokenize(t);
      Map<String, Object> c = new LinkedHashMap<>();
      if (t.length() <= 200) {
        c.put("text", t);
      } else if (t.startsWith("abcabc")) {
        c.put("recipe", "abc*5461+!tail");
      } else if (t.startsWith("xxx")) {
        c.put("recipe", "x*20000");
      } else if (t.startsWith("word ")) {
        c.put("recipe", "word *5000");
      } else {
        c.put("recipe", "t{i}x for i<3000");
      }
      c.put("count", tokens.size());
      c.put("tokens_sha256", hex(sha256(String.join("\n", tokens))));
      if (tokens.size() <= 40) c.put("tokens", tokens);
      tok.add(c);
    }
    top.put("tokenize", tok);

    // Digests built from texts, with the queries they route.
    List<String> corpus =
        List.of(
            "Ubuntu 26.04 Desktop amd64",
            "Beyonc\u00e9 Lemonade 2016 flac",
            "Big Buck Bunny 1080p",
            "caf\u00e9 society documentary",
            "Linux kernel source 6.18");
    int[] sizes = {64, 100, 4096, 16384};
    List<Map<String, Object>> digests = new ArrayList<>();
    String[][] queries = {
      {"ubuntu"},
      {"ubuntu", "desktop"},
      {"ubuntu", "desktop", "nonexistentword"},
      {"beyonce", "lemonade"},
      {"cafe", "society", "documentary"},
      {"big", "buck", "bunny", "missing"},
      {"kernel", "linux", "source", "6", "18"},
      {"zzzzzz"},
      {"zzzzzz", "yyyyyy", "xxxxxx"},
      {},
      {"\u00fcbuntu"},
      {"UBUNTU", "Desktop"},
    };
    for (int size : sizes) {
      IndexDigest d = IndexDigest.build(corpus, size);
      Map<String, Object> m = obj("size", size, "digest", hex(d.toBytes()), "population", d.population(), "byte_length", d.byteLength());
      List<Map<String, Object>> qs = new ArrayList<>();
      for (String[] q : queries) {
        List<String> tokens = Arrays.asList(q);
        qs.add(
            obj(
                "tokens", tokens,
                "routes", d.routes(tokens),
                "might_contain_all", d.mightContainAll(tokens),
                "match_count", d.matchCount(tokens),
                "contains", tokens.stream().map(d::mightContain).toList()));
      }
      m.put("queries", qs);
      digests.add(m);
    }
    top.put("digests", digests);
    IndexDigest fromTok = IndexDigest.fromTokens(List.of("ubuntu", "Desktop Env", "x", "caf\u00e9"));
    top.put("from_tokens", obj("digest", hex(fromTok.toBytes()), "population", fromTok.population()));
    IndexDigest small = IndexDigest.build(List.of("alpha beta gamma"), 64);
    IndexDigest mid = IndexDigest.build(List.of("delta epsilon"), 4096);
    IndexDigest big = IndexDigest.build(List.of("zeta eta theta"), 16384);
    IndexDigest agg = IndexDigest.aggregate(List.of(small, mid, big));
    top.put(
        "aggregate",
        obj(
            "parts", List.of(hex(small.toBytes()), hex(mid.toBytes()), hex(big.toBytes())),
            "digest", hex(agg.toBytes()),
            "population", agg.population(),
            "empty", hex(IndexDigest.aggregate(List.of()).toBytes()).length()));
    List<Integer> required = new ArrayList<>();
    for (int n = 0; n <= 20; n++) required.add(IndexDigest.requiredHits(n));
    top.put("required_hits", required);

    // fromBytes: which raw frames Java accepts.
    List<Map<String, Object>> raw = new ArrayList<>();
    int[][] frames = {{0, 1}, {65, 1}, {65, 2}, {64, 1}, {1 + 64, 1}, {1 + 100, 1}, {1 + 128, 1}, {1 + 4096, 1}, {1 + 16384, 1}, {1 + 32768, 1}, {1 + 16385, 1}, {1 + 96, 1}};
    for (int[] f : frames) {
      byte[] b = new byte[f[0]];
      if (b.length > 0) b[0] = (byte) f[1];
      for (int i = 1; i < b.length; i += 7) b[i] = (byte) (i * 31);
      IndexDigest parsed = IndexDigest.fromBytes(b);
      raw.add(obj("length", f[0], "version", f[1], "valid", parsed != null, "population", parsed == null ? -1 : parsed.population()));
    }
    top.put("from_bytes", raw);
    return top;
  }

  static byte[] sha256(String s) {
    try {
      return java.security.MessageDigest.getInstance("SHA-256").digest(s.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }
}
