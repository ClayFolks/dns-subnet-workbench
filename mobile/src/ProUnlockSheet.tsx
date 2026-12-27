// Made by Farbod Yekta.
import React, { useState } from 'react';
import { View, Text, TextInput, Pressable, StyleSheet } from 'react-native';

interface Props {
  onUnlock: (key: string) => boolean;
  unlocked: boolean;
}

export function ProUnlockSheet({ onUnlock, unlocked }: Props) {
  const [key, setKey] = useState('');
  const [msg, setMsg] = useState('');

  if (unlocked) {
    return (
      <View style={styles.card}>
        <Text style={styles.ok}>Pro Unlocked · Lifetime Access Active</Text>
      </View>
    );
  }

  return (
    <View style={styles.card}>
      <Text style={styles.title}>Unlock Pro ($4.99)</Text>
      <Text style={styles.sub}>Enter your CF-DSW-... or CF-ALL-... license key:</Text>
      <TextInput
        style={styles.input}
        value={key}
        onChangeText={setKey}
        autoCapitalize="characters"
        placeholder="CF-DSW-XXXX-XXXX-XXXX"
        placeholderTextColor="#64748b"
      />
      <Pressable
        style={styles.btn}
        onPress={() => {
          const ok = onUnlock(key.trim());
          setMsg(ok ? 'Pro unlocked!' : 'Invalid license key for DNS, Subnet & Firewall Workbench.');
        }}
      >
        <Text style={styles.btnText}>Activate License</Text>
      </Pressable>
      {msg ? <Text style={styles.msg}>{msg}</Text> : null}
    </View>
  );
}

const styles = StyleSheet.create({
  card: { backgroundColor: '#111927', borderRadius: 12, padding: 14, borderWidth: 1, borderColor: '#24324a', marginTop: 12 },
  title: { color: '#e6edf7', fontSize: 15, fontWeight: '700', marginBottom: 4 },
  sub: { color: '#8fa1bc', fontSize: 12, marginBottom: 8 },
  input: { backgroundColor: '#0a0f18', color: '#e6edf7', borderWidth: 1, borderColor: '#24324a', borderRadius: 8, padding: 10, fontFamily: 'monospace', marginBottom: 8 },
  btn: { backgroundColor: '#0ea5e9', borderRadius: 8, padding: 10, alignItems: 'center' },
  btnText: { color: '#ffffff', fontWeight: '700' },
  ok: { color: '#34d399', fontWeight: '700' },
  msg: { color: '#fbbf24', fontSize: 12, marginTop: 8 }
});
