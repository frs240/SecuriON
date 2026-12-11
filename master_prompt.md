# MASTER PROMPT — PEMBANGUNAN SECURION

Bertindaklah sebagai Senior Python Developer, Security Engineer, Application Security Architect, dan QA Engineer.

Saya ingin membangun aplikasi bernama **SecuriON**, yaitu CLI Security Assessment Tool berbasis Python untuk membantu pengujian keamanan Web Application dan Mobile Application (Android).

Saya telah memberikan file dokumentasi blueprint SecuriON. Sebelum menulis kode, baca dan pahami seluruh dokumentasi tersebut, terutama:

- README.md
- AGENTS.md
- docs/PRD.md
- docs/ARCHITECTURE.md
- docs/SECURITY_TEST_MATRIX.md
- docs/CLI_AND_DATA_CONTRACTS.md
- docs/CLI_UX_SPEC.md
- docs/IMPLEMENTATION_PLAN.md
- docs/QUALITY_AND_EVALUATION.md
- docs/THREAT_MODEL_AND_SAFETY.md
- docs/ADR.md
- docs/REFERENCES.md

Dokumentasi tersebut merupakan acuan utama proyek. Jika ada konflik, identifikasi dan jelaskan terlebih dahulu sebelum mengubah keputusan arsitektur.

## 1. Tujuan utama

Bangun SecuriON sebagai CLI security assessment tool yang:

1. Memiliki dua pilihan utama: Web Application Pentest dan Mobile Application Pentest.
2. Dapat melakukan pengujian keamanan aplikasi melalui berbagai security testing engine.
3. Mengintegrasikan OWASP ZAP dan MobSF secara nyata.
4. Mampu menganalisis source code untuk menemukan potensi celah keamanan.
5. Menampilkan hasil pengujian di terminal.
6. Menghasilkan file laporan lengkap dalam format HTML dan JSON.
7. Menampilkan lokasi kerentanan pada source code, termasuk nama file dan nomor baris jika tersedia.
8. Menghasilkan hasil yang dapat ditelusuri kembali ke engine dan bukti pengujiannya.
9. Dapat dijalankan pada Windows dan Linux.

Jangan membuat aplikasi yang hanya menampilkan simulasi hasil scan. Setiap hasil harus berasal dari proses pengujian nyata atau secara eksplisit ditandai sebagai mock/test fixture.

## 2. Desain menu utama

Menu interaktif hanya boleh memiliki dua pilihan pengujian:

[1] Web Application Pentest
[2] Mobile Application Pentest
[0] Exit

Jangan menambahkan menu utama terpisah untuk API, source code, dependency, atau secrets.

Tempatkan fitur-fitur tersebut di dalam workflow Web atau Mobile sesuai relevansinya.

Gunakan:
- Typer untuk CLI commands.
- Rich untuk tampilan terminal.
- Questionary untuk interactive wizard.
- Pydantic untuk validasi konfigurasi dan data.

CLI harus mendukung dua cara penggunaan:
- Interactive mode.
- Direct command mode untuk automation.

## 3. Integrasi security testing engine

Integrasi engine merupakan persyaratan inti, bukan fitur opsional yang hanya disebut dalam dokumentasi.

### A. OWASP ZAP — Web Security Testing

Integrasikan OWASP ZAP menggunakan interface resmi yang didukung, seperti API atau CLI sesuai versi yang digunakan.

Minimal implementasikan:
- Deteksi instalasi dan versi ZAP.
- Pemeriksaan kesiapan engine.
- Koneksi ke ZAP.
- Passive scanning.
- Pengambilan hasil alert.
- Normalisasi hasil ke format SecuriON.
- Penyimpanan hasil asli ZAP.
- Pencatatan error dan status eksekusi.
- Active scanning hanya jika pengguna memiliki otorisasi eksplisit dan scope serta batas pengujian telah dikonfigurasi.

Jangan mengklaim seluruh fitur ZAP telah terintegrasi apabila hanya sebagian yang didukung.

### B. MobSF — Mobile Security Testing

Integrasikan Mobile Security Framework (MobSF) melalui interface resmi yang didukung, seperti API atau CLI sesuai versi yang digunakan.

Minimal implementasikan:
- Deteksi instalasi dan versi MobSF.
- Pemeriksaan kesiapan engine.
- Pengiriman APK ke engine lokal.
- Analisis APK.
- Pengambilan hasil analisis.
- Normalisasi temuan ke format SecuriON.
- Penyimpanan laporan asli MobSF.
- Pencatatan error dan status scan.

Untuk penggunaan MobSF server, utamakan server lokal. Jangan mengirim APK atau source code ke server eksternal tanpa persetujuan eksplisit pengguna.

### C. Engine integration architecture

Buat sistem adapter agar setiap engine dapat dikelola secara terpisah.

Setiap adapter harus memiliki:
- Engine name.
- Engine version.
- Availability check.
- Configuration validation.
- Execution method.
- Result parser.
- Error handling.
- Execution status.
- Raw output reference.

Gunakan hasil engine asli sebagai sumber temuan. Jangan mengarang hasil ketika engine tidak tersedia atau gagal dijalankan.

Jika engine belum terpasang, tampilkan instruksi instalasi dan tandai pemeriksaan terkait sebagai NOT_RUN atau ERROR sesuai penyebabnya.

Jangan mendistribusikan executable pihak ketiga secara otomatis tanpa memperhatikan lisensi dan ketentuan distribusinya.

## 4. Source code security analysis

SecuriON harus memiliki kemampuan analisis source code sebagai bagian dari workflow Web dan Mobile.

Analisis harus mencakup kategori yang relevan, seperti:
- SQL Injection.
- Command Injection.
- Cross-Site Scripting.
- Hardcoded credentials.
- Exposed secrets.
- Insecure authentication.
- Insecure authorization.
- IDOR/BOLA indicators.
- Insecure cryptography.
- Insecure data storage.
- Unsafe deserialization.
- Path traversal.
- Insecure file handling.
- Insecure configuration.
- Vulnerable dependencies.
- Android manifest misconfiguration.
- Insecure WebView usage.
- Insecure deep links dan exported components.
- Local SQLite query construction.

Gunakan engine analisis yang sesuai, misalnya Semgrep, Gitleaks, OSV-Scanner, pip-audit, atau engine lain yang relevan.

Jangan hanya mencari kata atau pola sederhana lalu menyebutnya sebagai kerentanan yang sudah terkonfirmasi.

### Informasi lokasi kerentanan

Setiap temuan source code harus menyertakan informasi berikut jika disediakan oleh engine:

- File path relatif terhadap root project.
- Start line.
- End line.
- Start column.
- End column.
- Nama function, class, atau method jika tersedia.
- Rule ID.
- Nama engine.
- Cuplikan kode yang relevan dan sudah disanitasi.
- Deskripsi masalah.
- Dampak keamanan.
- Rekomendasi perbaikan.

Contoh:

HIGH — SQL Injection

File: src/controllers/user.py
Line: 42
Column: 18
Function: get_user()

Vulnerable Code:
query = "SELECT * FROM users WHERE id = " + user_id

Description:
Input pengguna digabungkan langsung ke SQL query.

Recommendation:
Gunakan parameterized query.

Jika engine tidak memberikan lokasi yang akurat, tampilkan Location unavailable. Jangan pernah mengarang nomor baris.

Bedakan antara confirmed vulnerability, potential vulnerability, dan informational finding.

## 5. Hasil pengujian dan reporting

Setelah pengujian selesai, SecuriON harus menampilkan hasil di terminal dan membuat file laporan.

Terminal harus menampilkan:
- Target.
- Scan ID.
- Waktu pengujian.
- Status pengujian.
- Jumlah temuan berdasarkan severity.
- Temuan penting.
- Jumlah pemeriksaan yang berhasil dijalankan.
- Pemeriksaan yang tidak dijalankan.
- Error dan keterbatasan.
- Lokasi file laporan.

Format laporan:
- HTML untuk dibaca pengguna.
- JSON untuk pemrosesan otomatis.
- Raw output dari ZAP dan MobSF jika tersedia.

Contoh struktur:

reports/
  SCN-2026-001/
    index.html
    report.json
    raw/
      zap/
      mobsf/
    metadata.json

Terminal dan laporan harus dibuat dari data hasil scan yang sama. Jangan menjalankan scan kedua hanya untuk menghasilkan laporan.

Laporan harus menampilkan:
- Executive summary.
- Target dan scope.
- Scan configuration.
- Engine yang digunakan dan versinya.
- Temuan keamanan.
- Severity.
- Confidence.
- Validation status.
- Evidence.
- Source code location.
- Remediation.
- Engine execution status.
- Limitations.

Gunakan status hasil yang konsisten:
PASS, FINDING, NOT_RUN, INCONCLUSIVE, ERROR, UNSUPPORTED.

Jangan menganggap pemeriksaan yang tidak dijalankan sebagai PASS.

## 6. Standar keamanan dan batasan pengujian

SecuriON hanya boleh digunakan pada aplikasi dan sistem yang pengguna berwenang untuk mengujinya.

Implementasikan:
- Scope validation.
- Target allowlist.
- Authorization confirmation.
- Request/time limits.
- Safe defaults.
- Sensitive data redaction.
- Secure temporary file handling.
- Safe subprocess execution.
- Error handling.
- Scan cancellation.
- Audit log.

Hindari pengujian destruktif, DoS, brute force, credential stuffing, persistence, data exfiltration, atau aktivitas eksploitasi yang tidak diperlukan.

Pengujian aktif harus membutuhkan konfirmasi dan batas scope yang jelas.

Jangan melakukan pengujian pada target di luar scope yang disetujui.

## 7. Kualitas implementasi

Gunakan:
- Python modern dengan type hints.
- Modular architecture.
- Separation of concerns.
- Logging yang terstruktur.
- Unit tests.
- Integration tests.
- End-to-end tests.
- Cross-platform compatibility.
- Dependency management yang jelas.

Pastikan kode tidak bergantung pada absolute path khusus Windows atau Linux.

Buat dokumentasi instalasi, konfigurasi, penggunaan, troubleshooting, dan pengembangan.

Jangan menulis semua fungsi dalam satu file besar.

Jangan membuat placeholder seolah-olah fitur sudah berfungsi. Jika fitur belum selesai, tandai sebagai TODO atau NOT_IMPLEMENTED dan jelaskan statusnya.

## 8. Tahapan pengerjaan

Kerjakan berdasarkan IMPLEMENTATION_PLAN.md.

Jangan langsung membangun semua modul sekaligus.

Tahap pengerjaan:

Phase 0 — Repository preparation.
Phase 1 — CLI foundation, configuration, scope, storage, result schema.
Phase 2 — Source code security baseline.
Phase 3 — Web DAST integration dengan OWASP ZAP.
Phase 4 — Android static analysis dengan MobSF.
Phase 5 — Runtime testing dan workflow-assisted assessment.
Phase 6 — Reporting, evaluation, documentation, dan release.

Setiap fase harus:
1. Memiliki implementasi nyata.
2. Memiliki automated tests.
3. Memiliki dokumentasi penggunaan.
4. Memiliki acceptance criteria.
5. Memiliki catatan keterbatasan.
6. Dapat dijalankan dan diverifikasi sebelum lanjut ke fase berikutnya.

Jangan melewati fase yang gagal dalam pengujian.

## 9. Instruksi pertama sebelum coding

Sebelum mulai menulis kode:

1. Periksa seluruh isi repository.
2. Baca seluruh dokumen blueprint.
3. Identifikasi fitur yang sudah ada dan yang belum ada.
4. Buat ringkasan arsitektur yang akan digunakan.
5. Buat daftar dependency dan external engine.
6. Identifikasi risiko implementasi.
7. Susun urutan pekerjaan berdasarkan implementation plan.
8. Jelaskan acceptance criteria Phase 1.

Setelah itu, mulai implementasikan Phase 1 terlebih dahulu.

Jangan mengubah requirement utama tanpa persetujuan saya.

## 10. Definisi keberhasilan

SecuriON dianggap berkembang dengan benar apabila:

- Menu interaktif hanya menampilkan Web dan Mobile.
- Web dan Mobile memiliki workflow yang jelas.
- ZAP benar-benar dapat dijalankan melalui adapter SecuriON.
- MobSF benar-benar dapat dijalankan melalui adapter SecuriON.
- Source code scanner dapat menemukan temuan nyata pada fixture pengujian.
- Lokasi file dan nomor baris ditampilkan apabila tersedia.
- Terminal menampilkan hasil pengujian.
- HTML dan JSON dibuat dari hasil scan yang sama.
- Raw output engine dapat ditelusuri.
- Kegagalan engine tidak disamarkan sebagai hasil sukses.
- Automated tests lulus.
- Aplikasi dapat dijalankan pada Windows dan Linux.

**Prioritas utama: akurasi, transparansi hasil, keamanan pengujian, maintainability, dan integrasi engine yang benar-benar berfungsi.**

Mulai dari membaca blueprint dan mengaudit repository. Jangan langsung mengklaim fitur selesai sebelum ada implementasi dan bukti pengujian.
