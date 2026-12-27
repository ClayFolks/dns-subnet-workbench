// Made by Farbod Yekta.
import React, { useState } from 'react';
import { SafeAreaView, ScrollView, Text, TextInput, View, StyleSheet } from 'react-native';
import { parseIPv4CIDR } from './src/cidr';
import { ProUnlockSheet } from './src/ProUnlockSheet';

export default function App() {
  const [cidr, setCidr] = useState('10.20.4.55/24');
  const [unlocked, setUnlocked] = useState(false);
  const res = parseIPv4CIDR(cidr);

  return (
    <SafeAreaView style={styles.root}>
      <ScrollView contentContainerStyle={styles.body}>
        <Text style={styles.h1}>DNS, Subnet &amp; Firewall Workbench</Text>
        <Text style={styles.sub}>Offline IPv4 CIDR Inspector · Mobile Companion</Text>
        <TextInput
          style={styles.input}
          value={cidr}
          onChangeText={setCidr}
          autoCapitalize="none"
          placeholder="10.20.0.0/16"
          placeholderTextColor="#64748b"
        />
        {res.ok ? (
          <View style={styles.grid}>
            <Text style={styles.row}>CIDR: {res.cidr}</Text>
            <Text style={styles.row}>Network: {res.network}</Text>
            <Text style={styles.row}>Broadcast: {res.broadcast}</Text>
            <Text style={styles.row}>Netmask: {res.netmask}</Text>
            <Text style={styles.row}>Range: {res.firstUsable} – {res.lastUsable}</Text>
            <Text style={styles.row}>Usable Hosts: {res.usableHosts}</Text>
          </View>
        ) : (
          <Text style={styles.err}>{res.error}</Text>
        )}
        <ProUnlockSheet
          unlocked={unlocked}
          onUnlock={(k) => {
            const valid = /^CF-(DSW|ALL)-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/.test(k.toUpperCase());
            if (valid) setUnlocked(true);
            return valid;
          }}
        />
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  root: { flex: 1, backgroundColor: '#0b111c' },
  body: { padding: 18 },
  h1: { color: '#e6edf7', fontSize: 20, fontWeight: '700' },
  sub: { color: '#8fa1bc', fontSize: 12, marginBottom: 14 },
  input: { backgroundColor: '#0a0f18', color: '#e6edf7', borderWidth: 1, borderColor: '#24324a', borderRadius: 8, padding: 12, fontFamily: 'monospace', marginBottom: 12 },
  grid: { backgroundColor: '#111927', borderRadius: 10, padding: 12, borderWidth: 1, borderColor: '#24324a' },
  row: { color: '#e6edf7', fontFamily: 'monospace', fontSize: 13, marginBottom: 5 },
  err: { color: '#f87171', fontSize: 13 }
});
