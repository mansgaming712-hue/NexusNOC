# Pengumuman NexusNOC 0.1 (draf, belum diposting)

NexusNOC 0.1 sudah rilis: alat observabilitas jaringan open source yang bisa kamu jalankan sendiri. NexusNOC menggantikan
Who's On My WiFi, yang dulu cuma menampilkan perangkat di jaringan rumah. Sekarang cakupannya jauh lebih luas.

**Prinsipnya sederhana: tidak ada angka palsu.** Paket yang hilang dihitung sebagai loss, bukan 0 ms. Periode tanpa data
tampil sebagai celah. Laporan SLA selalu menampilkan cakupan (coverage) di samping ketersediaan, jadi probe yang mati
tidak bisa terlihat seperti uptime 100 %.

Yang sudah bisa:

- Cek ICMP (IPv4 dan IPv6), TCP, HTTP(S), TLS (masa berlaku sertifikat), DNS dan NTP, interval 1 detik sampai 24 jam.
- MTR terus-menerus: loss dan latensi per hop, membedakan rate-limit ICMP di hop tengah dari loss yang sebenarnya,
  deteksi ECMP, riwayat perubahan rute, dan info pemilik ASN (opsional).
- Alert dan insiden: loss, latensi, p95, jitter, sertifikat, skor anomali; dengan hysteresis, jadwal maintenance dan
  dependensi. Notifikasi ke webhook, Slack, Discord, Teams, Telegram dan email.
- Laporan SLA (bisa ekspor CSV) dan laporan bukti untuk ISP yang bisa dicetak ke PDF.
- Multi-tenant dengan lima peran, token API ber-scope, 2FA (TOTP), dan audit log.

Cara coba:

```bash
git clone https://github.com/mansgaming712-hue/nexusnoc.git
cd nexusnoc && docker compose up -d --build
```

Buka http://localhost:8080 dan buat akun admin pertama. Mau lihat dulu tanpa memantau apa pun? Jalankan mode demo:
`docker compose --profile demo up -d --build` lalu buka http://localhost:8081. Mode demo selalu diberi label jelas.

Hasil uji di mesin 4 core: 1.000 cek setiap 10 detik berjalan tanpa satu pun jadwal terlewat, dengan memori 84 MB.

Yang belum ada: SNMP, NetFlow, BGP, agen terdistribusi, high availability dan SSO. Semuanya ada di roadmap dan ditulis
apa adanya di dokumentasi. Lisensi Apache-2.0. Masukan dan kontribusi sangat diterima.

#OpenSource #NetworkEngineer #MonitoringJaringan #NOC #Golang #SelfHosted #ProgrammerIndonesia
