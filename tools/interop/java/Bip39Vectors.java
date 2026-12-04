package com.frostwire.search.relay;

import static com.frostwire.search.relay.AppVectorGen.*;

import com.frostwire.crypto.Bip39Mnemonic;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** BIP39 seed phrase vectors. */
final class Bip39Vectors {
  private Bip39Vectors() {}

  static Map<String, Object> generate() {
    Map<String, Object> top = new LinkedHashMap<>();
    top.put("area", "bip39");
    List<Map<String, Object>> encode = new ArrayList<>();
    List<byte[]> entropies = new ArrayList<>();
    entropies.add(new byte[32]);
    byte[] ff = new byte[32];
    java.util.Arrays.fill(ff, (byte) 0xff);
    entropies.add(ff);
    for (int base : new int[] {0, 1, 0x50, 0xA0, 0xF0}) entropies.add(seed(base));
    for (int n : new int[] {16, 20, 24, 28}) entropies.add(fill(n, 0x11));
    entropies.add(HEX.parseHex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"));
    for (byte[] e : entropies) {
      encode.add(obj("entropy", hex(e), "mnemonic", Bip39Mnemonic.entropyToMnemonic(e)));
    }
    top.put("encode", encode);

    String good = Bip39Mnemonic.entropyToMnemonic(seed(1));
    String twelve = Bip39Mnemonic.entropyToMnemonic(fill(16, 3));
    String[] words = good.split(" ");
    String badChecksum = good.replaceFirst(words[23] + "$", words[23].equals("zoo") ? "abandon" : "zoo");
    String[][] cases = {
      {"canonical", good},
      {"upper case", good.toUpperCase()},
      {"mixed case with edges", "  " + good.replace(" ", "  ").toUpperCase() + "  "},
      {"commas and semicolons", good.replace(" ", ", ").replaceFirst(", ", "; ")},
      {"tabs and newlines", good.replace(" ", "\t\n")},
      {"no-break spaces", good.replace(" ", " ")},
      {"ideographic spaces", good.replace(" ", "　")},
      {"en spaces", good.replace(" ", " ")},
      {"fullwidth letters", good.replace("a", "ａ")},
      {"unicode lowercase", good.replace("a", "A")},
      {"twelve words", twelve},
      {"bad checksum", badChecksum},
      {"unknown word", good.replaceFirst(words[3], "notaword")},
      {"23 words", good.substring(0, good.lastIndexOf(' '))},
      {"25 words", good + " abandon"},
      {"empty", ""},
      {"only spaces", "   "},
      {"only commas", ",,,"},
      {"leading comma", "," + good},
      {"vertical tab", good.replace(" ", "\u000b")},
      {"form feed", good.replace(" ", "\f")},
      {"zero width space", good.replace(" ", "​")},
      {"accent", good.replaceFirst(words[0], words[0] + "́")},
    };
    List<Map<String, Object>> decode = new ArrayList<>();
    for (String[] c : cases) {
      Map<String, Object> m = obj("name", c[0], "phrase", c[1], "normalized", Bip39Mnemonic.normalize(c[1]));
      try {
        m.put("entropy", hex(Bip39Mnemonic.mnemonicToEntropy(c[1])));
      } catch (RuntimeException e) {
        m.put("entropy", null);
      }
      try {
        m.put("seed", hex(IdentityLifecycle.seedFromPhrase(c[1])));
      } catch (RuntimeException e) {
        m.put("seed", null);
      }
      decode.add(m);
    }
    top.put("decode", decode);
    return top;
  }
}
