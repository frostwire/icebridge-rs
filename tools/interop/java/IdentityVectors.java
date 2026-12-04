package com.frostwire.search.relay;

import static com.frostwire.search.relay.AppVectorGen.*;

import com.frostwire.util.Bencode;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/** Identity record vectors. */
final class IdentityVectors {
  private IdentityVectors() {}

  static IdentityRecord signed(
      IdentityKeys id,
      byte[] x,
      int utp,
      int rudp,
      String role,
      long caps,
      String version,
      int wire,
      long first,
      long last)
      throws Exception {
    Method m =
        IdentityRecord.class.getDeclaredMethod(
            "signed",
            byte[].class,
            byte[].class,
            byte[].class,
            int.class,
            int.class,
            String.class,
            long.class,
            String.class,
            int.class,
            long.class,
            long.class,
            PrivateKey.class);
    m.setAccessible(true);
    return (IdentityRecord)
        m.invoke(null, id.nodeId(), id.ed25519PubRaw(), x, utp, rudp, role, caps, version, wire, first, last, id.ed25519().getPrivate());
  }

  static Map<String, Object> describe(String name, byte[] bencoded) {
    Map<String, Object> m = obj("name", name, "bencode", hex(bencoded));
    IdentityRecord r;
    try {
      r = IdentityRecord.fromBencode(bencoded);
    } catch (RuntimeException e) {
      r = null;
    }
    m.put("valid", r != null);
    if (r != null) {
      m.put("node_id", hex(r.nodeId()));
      m.put("ed25519_pub", hex(r.ed25519Pub()));
      m.put("x25519_pub", hex(r.x25519Pub()));
      m.put("utp_port", r.utpPort());
      m.put("rudp_port", r.rudpPort());
      m.put("role", r.role());
      m.put("caps", r.capabilities());
      m.put("ib_ver", r.icebridgeVersion());
      m.put("wire_version", r.version());
      m.put("first_seen", r.firstSeen());
      m.put("last_seen", r.lastSeen());
      m.put("reencoded", hex(r.toBencode()));
      m.put("canonical", hex(r.canonicalBytes()));
    }
    return m;
  }

  /** A dictionary signed over the encoding of its (mutated) canonical members. */
  static byte[] resign(IdentityKeys id, Map<String, Object> members, boolean addSig) throws Exception {
    Map<String, Object> m = new TreeMap<>(members);
    m.remove("sig");
    byte[] sig = sign(id, Bencode.encode(m));
    if (addSig) m.put("sig", b64(sig));
    return Bencode.encode(m);
  }

  static Map<String, Object> generate() throws Exception {
    IdentityKeys id = IdentityKeys.fromSeed(seed(7));
    byte[] x = fill(32, 0x20);
    Map<String, Object> top = new LinkedHashMap<>();
    top.put("area", "identity_record");
    top.put("seed", hex(seed(7)));
    top.put("x25519_pub", hex(x));

    List<Map<String, Object>> records = new ArrayList<>();
    long t = 1_764_806_400L;
    int[] versions = {1, 2, 3, 4};
    String[] roles = {"BOTH", "FORWARDER", "CLIENT", "weird role"};
    for (int v : versions) {
      for (String role : roles) {
        long caps = NodeCapabilities.fromRole(role) + (v == 3 ? 128 : 0);
        IdentityRecord r = signed(id, x, 6888, 6889, role, caps, "FrostWire 7.1.6", v, t, t + 600);
        records.add(describe("v" + v + " " + role, r.toBencode()));
      }
    }
    top.put("records", records);

    List<Map<String, Object>> cases = new ArrayList<>();
    IdentityRecord base = signed(id, x, 6888, 6889, "BOTH", 0b100010, "9.9.9", 4, t, t + 5);
    byte[] baseBytes = base.toBencode();
    cases.add(describe("valid", baseBytes));
    cases.add(describe("empty", new byte[0]));
    cases.add(describe("not bencode", "hello".getBytes(StandardCharsets.UTF_8)));
    cases.add(describe("trailing garbage", concat(baseBytes, "x".getBytes())));
    cases.add(describe("list not dict", "le".getBytes()));
    Map<String, Object> dict = Bencode.decodeDictionary(baseBytes);
    // an unsigned extra member is ignored
    Map<String, Object> extra = new LinkedHashMap<>(dict);
    extra.put("zzz_extra", 5L);
    cases.add(describe("extra member", Bencode.encode(extra)));
    // signature flipped
    byte[] flipped = baseBytes.clone();
    flipped[flipped.length - 5] ^= 1;
    cases.add(describe("signature flipped", flipped));
    // semantic mutations, each re-signed over its own members so only the rule under test fails
    Map<String, Object> canon = new TreeMap<>(dict);
    canon.remove("sig");
    String[][] mutations = {
      {"first_seen zero", "first_seen", "0"},
      {"first_seen negative", "first_seen", "-5"},
      {"last_seen before first_seen", "last_seen", "1"},
      {"utp_port out of int range", "utp_port", "2147483648"},
      {"utp_port negative", "utp_port", "-1"},
      {"rudp_port out of int range", "rudp_port", "-2147483649"},
      {"version 5", "v", "5"},
      {"version 0", "v", "0"},
      {"version negative", "v", "-1"},
      {"caps negative", "caps", "-1"},
    };
    for (String[] mu : mutations) {
      Map<String, Object> c = new TreeMap<>(canon);
      c.put(mu[1], Long.parseLong(mu[2]));
      cases.add(describe(mu[0], resign(id, c, true)));
    }
    String[] drops = {"v", "node_id", "ed25519_pub", "x25519_pub", "utp_port", "first_seen", "last_seen", "sig", "rudp_port", "role", "caps", "ib_ver"};
    for (String k : drops) {
      Map<String, Object> c = new TreeMap<>(canon);
      c.remove(k);
      byte[] bytes = k.equals("sig") ? Bencode.encode(c) : resign(id, c, true);
      cases.add(describe("missing " + k, bytes));
    }
    Object[][] retypes = {
      {"role as integer", "role", 5L},
      {"role empty", "role", ""},
      {"caps as string", "caps", "x"},
      {"node_id short", "node_id", "abcd"},
      {"node_id uppercase", "node_id", hex(id.nodeId()).toUpperCase()},
      {"node_id bad hex", "node_id", "zz".repeat(20)},
      {"ed25519_pub short", "ed25519_pub", b64(new byte[31])},
      {"ed25519_pub padded", "ed25519_pub", b64(id.ed25519PubRaw()) + "="},
      {"x25519_pub short", "x25519_pub", b64(new byte[31])},
      {"ib_ver integer", "ib_ver", 4L},
    };
    for (Object[] rt : retypes) {
      Map<String, Object> c = new TreeMap<>(canon);
      c.put((String) rt[1], rt[2]);
      cases.add(describe((String) rt[0], resign(id, c, true)));
    }
    // non-canonical bencoding is refused before any field is read
    cases.add(describe("keys out of order", "d1:vi4e1:ai1ee".getBytes()));
    cases.add(describe("leading zero integer", "d1:vi04ee".getBytes()));
    top.put("decode", cases);

    // updated last_seen re-signs at version 4
    IdentityRecord old = signed(id, x, 6888, 6889, "CLIENT", 34, "1.0", 2, t, t + 1);
    IdentityRecord updated = old.withUpdatedLastSeen(t + 900, id.ed25519().getPrivate());
    top.put("updated", obj("from", hex(old.toBencode()), "to", hex(updated.toBencode()), "at", t + 900));
    top.put("files", files());
    return top;
  }

  static byte[] der(String prefixHex, byte[] key) {
    byte[] prefix = HEX.parseHex(prefixHex);
    byte[] out = new byte[prefix.length + key.length];
    System.arraycopy(prefix, 0, out, 0, prefix.length);
    System.arraycopy(key, 0, out, prefix.length, key.length);
    return out;
  }

  /** An identity with fixed keys: the Ed25519 seed and an X25519 scalar, so files are repeatable. */
  static IdentityKeys fixedKeys(int seedBase, byte[] xSecret, java.security.Provider provider)
      throws Exception {
    IdentityKeys ed = IdentityKeys.fromSeed(seed(seedBase));
    byte[] xPub =
        new org.bouncycastle.crypto.params.X25519PrivateKeyParameters(xSecret, 0)
            .generatePublicKey()
            .getEncoded();
    java.security.KeyFactory kf =
        provider == null
            ? java.security.KeyFactory.getInstance("XDH")
            : java.security.KeyFactory.getInstance("X25519", provider);
    java.security.KeyPair x =
        new java.security.KeyPair(
            kf.generatePublic(
                new java.security.spec.X509EncodedKeySpec(der("302a300506032b656e032100", xPub))),
            kf.generatePrivate(
                new java.security.spec.PKCS8EncodedKeySpec(
                    provider == null
                        ? der("302e020100300506032b656e04220420", xSecret)
                        : org.bouncycastle.crypto.util.PrivateKeyInfoFactory.createPrivateKeyInfo(
                                new org.bouncycastle.crypto.params.X25519PrivateKeyParameters(xSecret, 0))
                            .getEncoded())));
    java.lang.reflect.Constructor<IdentityKeys> c =
        IdentityKeys.class.getDeclaredConstructor(java.security.KeyPair.class, java.security.KeyPair.class);
    c.setAccessible(true);
    return c.newInstance(ed.ed25519(), x);
  }

  /** identity.dat bytes Java writes, and what Java makes of damaged copies. */
  static List<Map<String, Object>> files() throws Exception {
    List<Map<String, Object>> out = new ArrayList<>();
    org.bouncycastle.jce.provider.BouncyCastleProvider bc = new org.bouncycastle.jce.provider.BouncyCastleProvider();
    for (int base : new int[] {7, 0xA0, 0}) {
      byte[] xSecret = fill(32, base + 0x31);
      for (boolean useBc : new boolean[] {true, false}) {
        IdentityKeys keys = fixedKeys(base, xSecret, useBc ? bc : null);
        java.io.File f = java.io.File.createTempFile("identity", ".dat");
        IdentityKeys.save(keys, f);
        byte[] bytes = java.nio.file.Files.readAllBytes(f.toPath());
        f.delete();
        out.add(fileCase((useBc ? "saved by Java with BouncyCastle keys, seed " : "jdk layout, seed ") + base, bytes, keys));
        if (base == 7 && !useBc) {
          out.add(fileCase("trailing byte", concat(bytes, new byte[] {1}), keys));
          out.add(fileCase("truncated", java.util.Arrays.copyOf(bytes, bytes.length - 1), keys));
          byte[] pub = bytes.clone();
          pub[60] ^= 1;
          out.add(fileCase("ed25519 public key altered", pub, keys));
          byte[] hdr = bytes.clone();
          hdr[5] ^= 1;
          out.add(fileCase("pkcs8 header altered", hdr, keys));
          byte[] xpub = bytes.clone();
          xpub[xpub.length - 1] ^= 1;
          out.add(fileCase("x25519 public key altered", xpub, keys));
        }
      }
    }
    return out;
  }

  static Map<String, Object> fileCase(String name, byte[] bytes, IdentityKeys original) throws Exception {
    java.io.File f = java.io.File.createTempFile("identity", ".dat");
    java.nio.file.Files.write(f.toPath(), bytes);
    Map<String, Object> m = obj("name", name, "file", hex(bytes));
    try {
      IdentityKeys loaded = IdentityKeys.load(f);
      m.put("loads", true);
      m.put("ed25519_pub", hex(loaded.ed25519PubRaw()));
      m.put("x25519_pub", hex(loaded.x25519PubRaw()));
    } catch (Exception e) {
      m.put("loads", false);
    }
    f.delete();
    return m;
  }

  static byte[] concat(byte[] a, byte[] b) {
    byte[] out = new byte[a.length + b.length];
    System.arraycopy(a, 0, out, 0, a.length);
    System.arraycopy(b, 0, out, a.length, b.length);
    return out;
  }
}
