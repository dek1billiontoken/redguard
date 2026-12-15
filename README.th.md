<p align="center">
  <img src="./assets/redguard.png" alt="redguard logo: a vintage cartoon guard turtle mascot with a crimson shell and red bandana" width="200">
</p>

<h1 align="center">redguard</h1>

<p align="center">
  <a href="README.md">English</a> · <b>ภาษาไทย</b>
</p>

<p align="center">
  <b>ตัวป้องกันความปลอดภัยภาษา Rust สำหรับทั้งช่วงพัฒนาและรันไทม์</b><br>
  กันช่องโหว่ไม่ให้หลุดเข้าโค้ดตั้งแต่ก่อน commit และหยุดการโจมตีจริงได้แบบเรียลไทม์<br>
  ใช้งานคู่กับ <a href="https://github.com/dek1billiontoken/reddog">reddog</a> (ตัวสแกนช่องโหว่) และ <a href="https://github.com/dek1billiontoken/ast">ast</a> (สนามทดสอบ)
</p>

<p align="center">
  <a href="#เริ่มต้นใช้งานด่วน">เริ่มต้นใช้งาน</a> ·
  <a href="#ตารางคำสั่งทั้งหมด">คำสั่งทั้งหมด</a> ·
  <a href="#ระบบป้องกันตัวเอง-5-ชั้น-self-protection">ป้องกันตัวเอง 5 ชั้น</a> ·
  <a href="#การติดตั้ง">ติดตั้ง</a> ·
  <a href="#หน้าเว็บ-dashboard">Dashboard</a>
</p>

---

## ทำไมต้องใช้ redguard

`reddog` ทำหน้าที่ค้นหาช่องโหว่ที่มีอยู่แล้วในโค้ดและเครื่องเซิร์ฟเวอร์ ส่วน **`redguard`** ทำหน้าที่กันช่องโหว่ใหม่ไม่ให้หลุดเข้ามาตอนพัฒนา และเฝ้าระวัง/สกัดกั้นการโจมตีเมื่อระบบขึ้นรันจริง

- **แจ้งเตือนเป็นค่าเริ่มต้น (Report-only by default):** ไม่แก้ ไม่ลบไฟล์ และไม่แบนใครอัตโนมัติจนกว่าจะเปิด `--enforce`
- **ตอบสนองแบบเรียลไทม์ (`--follow`):** เฝ้า Access Log, `systemd-journald`, `/proc` และ File Integrity ต่อเนื่องและตอบสนองภายในไม่ถึงวินาที
- **พร้อมรับมือ AI Attack Agent:** มีโหมด `--strict-ai`, กับดักล่อ `--honey-prompts` และ `proc-watch` สำหรับแช่แข็งโปรเซส RCE ทันที
- **ออกแบบให้แฮกเกอร์ปิดตายาก:** เขียนด้วย Safe Rust 100% (`#![forbid(unsafe_code)]`), มี `self-check` ตรวจไบนารีตัวเอง, จำกัดเพดาน RAM/CPU และสำรอง Audit Log ลง `journald` เมื่อ Webhook ถูกตัด

---

## เริ่มต้นใช้งานด่วน

### 1. กันช่องโหว่ตอนพัฒนา & CI
```bash
# ติดตั้ง git pre-commit hook สแกนเฉพาะไฟล์ที่ stage ด้วย reddog แบบ offline
redguard hook install

# ตรวจแพ็กเกจก่อนติดตั้ง (มัลแวร์ OSV, ชื่อเลียนแบบ, CVE, เวอร์ชันใหม่อายุน้อยกว่า 3 วัน)
redguard check-pkg npm express
redguard check-pkg PyPI requests --min-age 7d

# ตรวจทุกแพ็กเกจใน lock files และตรวจ GitHub Actions workflows
redguard check-lock .
redguard check-ci .github/workflows --strict
```

### 2. เฝ้าระวังและหยุดการโจมตีตอนรันจริง
```bash
# เฝ้า web access log สด ๆ พร้อมกับดักล่อ AI agent และโหมด strict-ai
sudo redguard web-watch \
  --log /var/log/nginx/access.log \
  --follow --honey-prompts --strict-ai \
  --enforce --webhook https://hooks.example.com/alerts

# เฝ้า SSH brute force โดยตรงจาก systemd-journald
sudo redguard ssh-watch --journal --follow --enforce

# แช่แข็ง (SIGSTOP) child process ต้องสงสัย (sh, bash, curl, nc, python) ที่แตกจากเว็บเซิร์ฟเวอร์
sudo redguard proc-watch --follow --enforce

# สร้าง baseline และเฝ้าความถูกต้องของไฟล์สำคัญ (FIM)
sudo redguard fim init --baseline /etc/redguard/fim.json /var/www /usr/local/bin
sudo redguard fim watch --baseline /etc/redguard/fim.json --enforce
```

### 3. ตรวจความถูกต้องของตัวโปรแกรมเอง (Self-FIM)
```bash
# ตรวจ SHA-256 และสิทธิ์ไฟล์ของไบนารี redguard และไฟล์ตั้งค่า
redguard self-check --config /etc/redguard/redguard.env --json
redguard self-check --expect-sha256 <SHA256_HEX>
```

---

## ตารางคำสั่งทั้งหมด

| คำสั่ง | ช่วงเวลา | หน้าที่ | การบล็อก / Exit Code |
| --- | --- | --- | --- |
| `redguard hook install\|run\|baseline` | พัฒนา | Pre-commit hook สแกนไฟล์ที่ stage ด้วย `reddog` แบบ offline | บล็อก commit เมื่อพบ secret หรือช่องโหว่ระดับ HIGH+ |
| `redguard check-pkg <eco> <name>` | พัฒนา | เช็กมัลแวร์ (OSV), ชื่อเลียนแบบ, CVE และอายุเวอร์ชัน (`--min-age`) | exit `1` เมื่อพบมัลแวร์ ชื่อเลียนแบบ หรือเวอร์ชันใหม่เกินไป |
| `redguard check-lock [paths]` | พัฒนา / CI | ตรวจทุกเวอร์ชันใน lock files และแพ็กเกจที่มี install script | exit `1` เมื่อผิดนโยบาย |
| `redguard check-ci [paths]` | พัฒนา / CI | ตรวจ GitHub Actions ที่เสี่ยง (`pull_request_target`, script injection, ไม่ pin SHA) | exit `1` เมื่อพบระดับ HIGH (`--strict` รวม warning) |
| `redguard proxy` | รันจริง | Inline HTTP Reverse-Proxy WAF: ตรวจ URL, Header และ Body (SQLi, XSS, LFI, Command Injection, XXE, Webshell upload, `--honey-prompts`) **ก่อนส่งเข้าแอป** พร้อมตัด header ที่รั่วไหล (`--strip-headers`) | `--enforce`: บล็อกตั้งแต่**คำขอแรก**ด้วย `403 Forbidden` |
| `redguard web-watch` | รันจริง | จับ Web Shell (`.php`, `.jsp`, `.asp`, `.sh`, `.py`, `.rb`), `--honeypot-path`, `--honey-prompts`, SQLi, XSS, LFI, Command Injection/SSTI, API recon, AI agent และ burst (รองรับ Nginx/Apache และ AST log) | `--enforce`: แบน IP ผ่าน fail2ban |
| `redguard ssh-watch` | รันจริง | จับการเดารหัส SSH จาก auth log หรือ `systemd-journald` (`--journal`) | `--enforce`: แบน IP ผ่าน fail2ban |
| `redguard proc-watch` | รันจริง | เฝ้า `/proc` จับ web/app server ที่แตก shell หรือ downloader | `--enforce`: แช่แข็ง (`SIGSTOP`) หรือ `SIGKILL` |
| `redguard fim init\|check\|watch` | รันจริง | ตรวจ SHA-256, ขนาด และ mode ของไฟล์สำคัญแบบครั้งเดียวหรือเฝ้าต่อเนื่อง | `--enforce`: หยุดโปรเซสที่รันไฟล์ถูกเพิ่ม/แก้ไข |
| `redguard webshell-scan <root>` | รันจริง | สแกนหา web shell บนดิสก์, obfuscated eval, reverse shell และ PHP ในไฟล์รูป | exit `1` เมื่อพบ |
| `redguard self-check` | รันจริง | Self-FIM: ตรวจ SHA-256 และสิทธิ์ของไบนารี `redguard` และไฟล์ config | exit `2` หากค่าแฮชไม่ตรงหรือสิทธิ์ไม่ปลอดภัย |
| `redguard doctor` | รันจริง | ตรวจความแข็งแกร่งของโฮสต์แบบ read-only (SSH, fail2ban, firewall, DB ports) | exit `1` เมื่อพบความเสี่ยงระดับ HIGH |
| `redguard web` | รันจริง | Dashboard บน `127.0.0.1:8765` (ล็อกอินด้วย token, รองรับไทย/อังกฤษ) | กดแบน/ปลดแบนผ่าน fail2ban ได้ทันที |
| `redguard ban\|unban\|bans` | รันจริง | แบน ปลดแบน และดูรายการ IP ที่ถูกแบนพร้อมเหตุผล | ทำงานผ่าน fail2ban |

---

## ระบบป้องกันตัวเอง 5 ชั้น (Self-Protection)

1. **Anti-Tamper & Process Isolation:** `install.sh` ตั้งค่า systemd hardening ครบชุด (`NoNewPrivileges`, `ProtectSystem=full`, `LimitCORE=0`, `LockPersonality`, `RestrictSUIDSGID`, `ProtectKernel*`) พร้อมแฟล็ก `--immutable` สำหรับล็อกไบนารีด้วย `chattr +i` และ `proc-watch` ใช้ `SIGSTOP` เพื่อเก็บหน่วยความจำไว้สืบสวน
2. **Binary & Config Integrity (Self-FIM):** ตัวติดตั้งตรวจ `SHA256SUMS` ก่อนวางไฟล์, มีคำสั่ง `redguard self-check` และโหมด `web-watch --follow` จะเช็ก SHA-256 ของ `/proc/self/exe` ซ้ำทุก 60 วินาที
3. **Tamper-Resistant Telemetry:** ดึง SSH log ตรงจาก `systemd-journald` และระบบ `--webhook` มี Bounded Retry พร้อมพ่น `AUDIT` JSON ลง `stderr` เพื่อให้ `journald` เก็บหลักฐานต่อได้แม้เน็ตขาออกถูกตัด
4. **Code & Supply-Chain Hardening:** บังคับ `#![forbid(unsafe_code)]` ทั้งโปรเจกต์ ใช้ไลบรารีน้อยที่สุด และมี `deny.toml` (`cargo-deny`) กัน supply-chain แปลกปลอม
5. **Anti-Bypass, Resource Cap & Deception:** แปลง URL/Path ให้เป็นมาตรฐานก่อนตรวจ, จำกัดขนาด chunk (`1 MiB`), buffer (`256 KiB`) และความยาวบรรทัด (`16 KiB`) ร่วมกับ `MemoryMax=256M` / `CPUQuota=50%` ใน systemd พร้อม `--honey-prompts` วางกับดักล่อ AI Attack Agent

---

## การติดตั้ง

### เซิร์ฟเวอร์ Linux (ไบนารี + fail2ban jail + systemd services)
```bash
curl -fsSLO https://github.com/dek1billiontoken/redguard/releases/latest/download/install.sh
less install.sh
sudo sh install.sh                         # โหมดแจ้งเตือนอย่างเดียว (ค่าเริ่มต้น)
sudo sh install.sh --enforce --immutable   # เปิดแบนผ่าน fail2ban + ล็อกไบนารี chattr +i
```

- บันทึก IP ที่คุณ SSH เข้ามาลงรายชื่อห้ามแบนอัตโนมัติ (กันแบนตัวเอง)
- เก็บค่าตั้งไว้ที่ `/etc/redguard/redguard.env` (`chmod 600`) และติดตั้ง unit `redguard-web`, `redguard-ssh`, `redguard-dashboard`
- รองรับ `--from-source`, `--version vX.Y.Z`, `--webhook URL`, `--with-fail2ban`, `--dry-run` และ `--uninstall`

### คอมไพล์จากซอร์สโค้ด
```bash
cargo install --git https://github.com/dek1billiontoken/redguard --locked
```

---

## หน้าเว็บ Dashboard

```bash
sudo redguard web --access-log /var/log/nginx/access.log --journal
```
เปิดใช้งานที่ `http://127.0.0.1:8765` (ล็อกอินด้วย token ที่สร้างให้อัตโนมัติ) รองรับภาษาไทยและอังกฤษ

## Exit Codes

| รหัส | ความหมาย |
| --- | --- |
| `0` | ปกติ ไม่พบสิ่งผิดปกติ |
| `1` | พบช่องโหว่หรือตรวจจับการโจมตีได้ |
| `2` | `self-check` ตรวจพบไฟล์ถูกแก้ไขหรือสิทธิ์ไม่ปลอดภัย |
| `3` | เกิดข้อผิดพลาดในการรันหรือการตั้งค่า |

สัญญาอนุญาต: [MIT](LICENSE)
