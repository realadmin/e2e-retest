package org.e2eretest.app;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import org.json.JSONArray;
import org.json.JSONObject;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.List;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

public class NodeStore {
    public static class Item {
        public String id, remark, link;
    }
    private final SharedPreferences prefs;
    public NodeStore(Context ctx) {
        prefs = ctx.getSharedPreferences("e2e_nodes", Context.MODE_PRIVATE);
    }
    private SecretKey key() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias("e2e_node_key")) {
            return (SecretKey) ks.getKey("e2e_node_key", null);
        }
        KeyGenerator gen = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        gen.init(new KeyGenParameterSpec.Builder("e2e_node_key",
            KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .build());
        return gen.generateKey();
    }
    public List<Item> load() {
        List<Item> out = new ArrayList<>();
        try {
            String saved = prefs.getString("vault", "");
            if (saved.isEmpty()) return out;
            String[] parts = saved.split(":");
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key(),
                new GCMParameterSpec(128, Base64.decode(parts[0], Base64.DEFAULT)));
            String json = new String(cipher.doFinal(
                Base64.decode(parts[1], Base64.DEFAULT)), StandardCharsets.UTF_8);
            JSONArray arr = new JSONArray(json);
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.getJSONObject(i);
                Item item = new Item();
                item.id = o.getString("id");
                item.remark = o.getString("remark");
                item.link = o.getString("link");
                out.add(item);
            }
        } catch (Exception ignored) {}
        return out;
    }
    public void save(List<Item> items) throws Exception {
        JSONArray arr = new JSONArray();
        for (Item item : items) {
            JSONObject o = new JSONObject();
            o.put("id", item.id);
            o.put("remark", item.remark);
            o.put("link", item.link);
            arr.put(o);
        }
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key());
        String saved = Base64.encodeToString(cipher.getIV(), Base64.NO_WRAP) + ":" +
            Base64.encodeToString(cipher.doFinal(
                arr.toString().getBytes(StandardCharsets.UTF_8)), Base64.NO_WRAP);
        prefs.edit().putString("vault", saved).apply();
    }
}
