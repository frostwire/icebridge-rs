package com.frostwire.search.relay;

import static com.frostwire.search.relay.AppVectorGen.*;

import com.frostwire.search.relay.icebridge.IceBridgeHostCache;
import java.io.File;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** LAN beacon, host cache and DHT topic vectors. */
final class DiscoveryVectors {
  private DiscoveryVectors() {}

  static Map<String, Object> generate() throws Exception {
    Map<String, Object> top = new LinkedHashMap<>();
    top.put("area", "discovery");

    // ---- LAN beacon ----
    Method encode = LanPeerBeacon.class.getDeclaredMethod("encode", int.class);
    encode.setAccessible(true);
    Method decode = LanPeerBeacon.class.getDeclaredMethod("decode", byte[].class, int.class);
    decode.setAccessible(true);
    List<Map<String, Object>> enc = new ArrayList<>();
    for (int port : new int[] {1, 80, 6889, 65535}) {
      enc.add(obj("port", port, "hex", hex((byte[]) encode.invoke(null, port))));
    }
    List<Map<String, Object>> dec = new ArrayList<>();
    String[] datagrams = {
      "FWIB1 6889", "FWIB1 00080", "FWIB1 0", "FWIB1 65535", "FWIB1 65536", "FWIB1 999999", "FWIB1 ",
      "FWIB1", "FWIB1  80", "FWIB1 80 ", "FWIB1 8x", "FWIB1 -5", "FWIB1 +5", "fwib1 80", "FWIB2 80",
      "HELLO 80", "", "FWIB1 ٣٤", "FWIB1 12345", "FWIB1 123456",
    };
    for (String d : datagrams) {
      byte[] bytes = d.getBytes(StandardCharsets.UTF_8);
      dec.add(obj("hex", hex(bytes), "port", (int) (Integer) decode.invoke(null, bytes, bytes.length)));
    }
    byte[] long64 = ("FWIB1 80" + " ".repeat(56)).getBytes(StandardCharsets.US_ASCII);
    dec.add(obj("hex", hex(long64), "port", (int) (Integer) decode.invoke(null, long64, long64.length)));
    byte[] over = new byte[65];
    java.util.Arrays.fill(over, (byte) '1');
    dec.add(obj("hex", hex(over), "port", (int) (Integer) decode.invoke(null, over, over.length)));
    List<Map<String, Object>> priv = new ArrayList<>();
    for (String a : new String[] {"10.0.0.1", "10.255.255.255", "172.15.255.255", "172.16.0.0", "172.31.255.255", "172.32.0.0", "192.168.0.1", "192.167.1.1", "169.254.1.1", "127.0.0.1", "8.8.8.8", "100.64.0.1", "0.0.0.0", "224.0.0.1", "::1", "fd00::1", "fe80::1", "::ffff:10.0.0.1"}) {
      priv.add(obj("address", a, "private", LanPeerBeacon.isPrivateLanAddress(InetAddress.getByName(a))));
    }
    top.put("lan", obj("encode", enc, "decode", dec, "private", priv));

    // ---- host cache ----
    List<Map<String, Object>> parse = new ArrayList<>();
    String[] files = {
      "# IceBridge host cache\nvirginia1.frostwire.com:6889,BOTH,1700000000000,0\n10.0.0.2:6889,CLIENT,0,3\n",
      "a.example:1,,5,0\n",
      "a.example:1\n",
      "a.example:1,FORWARDER\n",
      "  spaced.example : 6889 , BOTH , 12 , 2 \n",
      "[2001:db8::1]:6889,BOTH,7,1\n",
      "ipv6-bare:::1:6889,BOTH,7,1\n",
      ":6889,BOTH,1,1\nnocolon,BOTH,1,1\nbad:port,BOTH,1,1\nok:80,BOTH,x,y\n",
      "a:80,BOTH,1,-5\n",
      "a:80,BOTH,9223372036854775807,2147483647\n",
      "a:80,BOTH,99999999999999999999,0\n",
      "# only a comment\n\n\n   \n",
      "dup:1,BOTH,1,0\ndup:1,CLIENT,2,0\n",
      "a:0,BOTH,1,0\nb:-1,BOTH,1,0\nc:99999,BOTH,1,0\n",
      "a:80,BOTH,1,0,extra,fields\n",
      "a:80,BOTH,1,0\r\nb:81,CLIENT,2,0\r\n",
    };
    for (String text : files) {
      File f = File.createTempFile("hostcache", ".txt");
      Files.writeString(f.toPath(), text);
      IceBridgeHostCache cache = new IceBridgeHostCache(f);
      List<Map<String, Object>> entries = new ArrayList<>();
      for (IceBridgeHostCache.Entry e : cache.getAll()) {
        entries.add(obj("host", e.host, "port", e.port, "role", e.role == null ? "" : e.role, "has_role", e.role != null, "last_success", e.lastSuccessfulPingMs, "failures", e.consecutiveFailures));
      }
      parse.add(obj("text", text, "entries", entries));
      f.delete();
    }
    // ---- host cache operations and what is saved ----
    List<Map<String, Object>> ops = new ArrayList<>();
    File f = File.createTempFile("hostcache", ".txt");
    f.delete();
    IceBridgeHostCache cache = new IceBridgeHostCache(f);
    List<String> script = new ArrayList<>();
    List<Object> results = new ArrayList<>();
    String[] steps = {
      "add a.example 6889 BOTH", "add b.example 6889 ", "add a.example 6889 CLIENT", "add a.example 6889 ",
      "fail a.example 6889", "fail a.example 6889", "fail a.example 6889", "fail a.example 6889",
      "fail a.example 6889", "fail a.example 6889", "fail b.example 1", "add c.example 70 FORWARDER",
      "add  0 BOTH", "add d.example 0 BOTH", "add d.example -1 BOTH", "fail b.example 6889",
    };
    for (String s : steps) {
      String[] p = s.split(" ", -1);
      script.add(s);
      if (p[0].equals("add")) {
        cache.addOrUpdate(p[1], Integer.parseInt(p[2]), p.length > 3 && !p[3].isEmpty() ? p[3] : null);
        results.add(null);
      } else {
        results.add(cache.markFailure(p[1], Integer.parseInt(p[2])));
      }
    }
    cache.save();
    String saved = Files.readString(f.toPath());
    f.delete();
    top.put("hostcache", obj("parse", parse, "steps", script, "results", results, "saved", saved, "max_failures", IceBridgeHostCache.MAX_CONSECUTIVE_FAILURES));

    // ---- DHT rendezvous topics ----
    List<Map<String, Object>> topics = new ArrayList<>();
    for (String t : new String[] {RelayConstants.TOPIC_PEERS, RelayConstants.TOPIC_RELAYS, RelayConstants.TOPIC_BOOTSTRAP, "x"}) {
      topics.add(obj("topic", t, "sha1", hex(RelayConstants.topicHash(t))));
    }
    List<Map<String, Object>> beats = new ArrayList<>();
    for (long ms : new long[] {0L, 3_599_999L, 3_600_000L, 1_764_806_400_000L, 1_764_809_999_999L, -1L, -3_600_001L}) {
      String name = RelayConstants.heartbeatTopic(ms);
      beats.add(obj("epoch_ms", ms, "topic", name, "sha1", hex(RelayConstants.topicHash(name))));
    }
    top.put("topics", obj("topics", topics, "heartbeats", beats, "salt", IdentityRecord.BEP46_SALT));
    return top;
  }
}
