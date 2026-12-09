<p align="center">
  <img src="./assets/redguard.jpg" alt="redguard logo: a crimson watchdog emblem inside a dark obsidian shield" width="200">
</p>

<h1 align="center">redguard</h1>

<p align="center">
  <a href="README.md">English</a> · <b>ภาษาไทย</b>
</p>

<p align="center">
  กันช่องโหว่ไม่ให้เข้ามาตอนพัฒนา และแจ้งเตือนเมื่อเครื่องที่รันอยู่ดูเหมือนถูกโจมตี<br>
  ตัวป้องกันคู่กับ <a href="https://github.com/dek1billiontoken/reddog">reddog</a> ที่เป็นตัวค้นหาช่องโหว่
</p>

---

reddog หาสิ่งที่ผิดอยู่แล้ว ส่วน redguard กันของใหม่ไม่ให้หลุดเข้ามา และบอกเมื่อมีสัญญาณการโจมตี ส่วนที่ทำงานบนเครื่องจริง **แจ้งเตือนเป็นค่าเริ่มต้น** ถ้าใส่ `--enforce` จะลงมือเอง: `ssh-watch` และ `web-watch` แบน IP ผ่าน fail2ban และ `fim check` หยุด process ที่รันไฟล์ที่ถูกเพิ่มหรือแก้ ถ้าใส่ `--follow` จะเฝ้า log แบบ real-time และแบนได้ภายในไม่ถึงวินาที redguard ไม่แก้หรือลบไฟล์

| คำสั่ง | ช่วง | ทำอะไร | บล็อกไหม |
| --- | --- | --- | --- |
| `redguard hook install` | พัฒนา | ติดตั้ง pre-commit hook สแกนเฉพาะไฟล์ที่ stage ด้วย reddog แบบ offline | บล็อก commit ที่เพิ่ม secret หรือช่องโหว่ระดับสูง |
| `redguard check-pkg <eco> <ชื่อ>` | พัฒนา | ก่อนติดตั้งแพ็กเกจ เช็กมัลแวร์ (OSV) ชื่อเลียนแบบแพ็กเกจดัง CVE และเวอร์ชันที่เพิ่งออกไม่ถึง 3 วัน | exit 1 เมื่อเป็นมัลแวร์ ชื่อเลียนแบบ หรือเวอร์ชันใหม่เกินไป |
| `redguard check-lock` | พัฒนา, CI | ทุกเวอร์ชันใน lock file: มัลแวร์ CVE เวอร์ชันที่ออกไม่ถึง 3 วัน (npm, PyPI) และแพ็กเกจที่รัน script ตอนติดตั้ง | exit 1 เมื่อเจอมัลแวร์หรือเวอร์ชันใหม่เกินไป |
| `redguard check-ci` | พัฒนา, CI | workflow ของ GitHub Actions ที่เสี่ยง: `pull_request_target` ที่รันโค้ดจาก PR, script injection จากชื่อ issue/PR, action ที่ไม่ pin SHA, ไม่มี `permissions:` | exit 1 เมื่อเจอระดับ HIGH (`--strict`: เตือนก็ fail) |
| `redguard fim init` / `fim check` / `fim watch` | รันจริง | จด hash ของไฟล์สำคัญ แล้วตรวจว่ามีอะไรถูกแก้ เพิ่ม หรือลบ (ตรวจรายครั้งหรือเฝ้าต่อเนื่องด้วย `watch`) | ใส่ `--enforce`: หยุด (หรือ kill) process ที่รันไฟล์ที่ถูกเพิ่ม/แก้ |
| `redguard proc-watch` | รันจริง | เฝ้า `/proc` จับ web/app server ที่แตก child process รัน `sh`, `bash`, `curl`, `wget`, `nc` หรือ interpreter | ใส่ `--enforce`: แช่แข็ง (`SIGSTOP`) หรือ kill child PID ทันที |
| `redguard ssh-watch` | รันจริง | นับการ login SSH ล้มเหลวต่อ IP จาก auth log | ใส่ `--enforce`: แบน IP ผ่าน fail2ban |
| `redguard web-watch` | รันจริง | จับการโจมตีหน้าเว็บจาก access log: web shell, path ลวง (`--honeypot-path`), SQLi, XSS, traversal, injection, Log4Shell, การหา `.env`/`.git`/API docs, เครื่องมือสแกน/AI agent, login brute force, 401/403 และ 404 ถี่ผิดปกติ, burst ความเร็วเครื่องจักร (`--strict-ai`) | ใส่ `--enforce`: แบน IP ผ่าน fail2ban |
| `redguard webshell-scan <web root>` | รันจริง | หา web shell บนดิสก์: โค้ดที่รัน input จาก request, eval ที่ซ่อนโค้ด, reverse shell, script ในโฟลเดอร์อัปโหลด, PHP ที่ซ่อนในไฟล์รูป, `.htaccess` ที่ทำให้ไฟล์อื่นรันเป็น PHP | ไม่ แจ้งด้วย exit 1 |
| `redguard ban` / `unban` / `bans` | รันจริง | แบนเอง ปลดแบน และดูรายการที่แบนอยู่พร้อมเหตุผล | ใช่ ผ่าน fail2ban |
| `redguard doctor` | รันจริง | ตรวจความปลอดภัยของเครื่อง: SSH ที่ให้ root หรือรหัสผ่าน login ได้, fail2ban และ jail, firewall ที่บล็อกเป็นค่าเริ่มต้น, อัปเดตความปลอดภัยอัตโนมัติ, ฐานข้อมูลหรือพอร์ตผู้ดูแลที่เปิดออกเน็ต | ไม่แก้อะไร exit 1 เมื่อเจอระดับ HIGH |
| `redguard web` | รันจริง | หน้าเว็บ dashboard: ใครถูกแบนและเพราะอะไร, ผู้โจมตีเว็บและ SSH ตอนนี้, ผลตรวจเครื่อง, ทุก action ที่ทำไป กดแบน/ปลดแบนได้ทันที มีภาษาไทย | ใช่ ผ่าน fail2ban ด้วยตัวกันพลาดชุดเดียวกัน |

## ติดตั้ง

บนเซิร์ฟเวอร์ (Linux, x86_64 หรือ aarch64) ตัวติดตั้งจะวางไฟล์ไว้ที่ `/usr/local/bin` เพิ่ม jail `redguard` ให้ fail2ban และเปิด service สามตัว: `redguard-web` (เฝ้า access log สด ๆ) `redguard-ssh` (เฝ้า auth log สด ๆ) และ `redguard-dashboard` (หน้าเว็บที่ `127.0.0.1:8765`)

```bash
curl -fsSLO https://github.com/dek1billiontoken/redguard/releases/latest/download/install.sh
less install.sh                 # อ่านก่อนรันด้วย root
sudo sh install.sh              # รายงานอย่างเดียว ดู alert ได้ที่ journalctl -u redguard-web -u redguard-ssh
sudo sh install.sh --enforce    # แบนผู้โจมตีผ่าน fail2ban
```

- โหลด binary ของ release ล่าสุดตาม CPU แล้วเทียบกับ `SHA256SUMS` ของ release ถ้าไม่ตรงจะไม่ติดตั้ง (`--from-source` คอมไพล์ด้วย cargo แทน, `--version vX.Y.Z` เลือก release)
- IP ที่คุณ SSH เข้ามาตอนติดตั้งจะอยู่ในรายชื่อห้ามแบนเสมอ พร้อมทุก `--allow IP/CIDR` ที่ใส่ (service ของ systemd มองไม่เห็น SSH session ของคุณ จึงต้องบันทึกไว้ตรงนี้ กันแบนตัวเอง)
- ค่าตั้งอยู่ที่ `/etc/redguard/redguard.env` (รวมถึง `WEBHOOK` และ `DASHBOARD_EXTRA`) รันตัวติดตั้งซ้ำเพื่ออัปเกรด ค่าเดิมยังอยู่ เปลี่ยนเฉพาะที่สั่ง (`--enforce`, `--report-only`, `--webhook URL`, `--allow` เพิ่ม)
- ไฟล์ที่ตัวติดตั้งไม่ได้เขียนเองจะไม่ถูกแตะ `--dry-run` ดูว่าจะเปลี่ยนอะไร `--uninstall` ถอนออก (เก็บ audit log และ token ของ dashboard ไว้) `--with-fail2ban` ติดตั้ง fail2ban ให้ถ้ายังไม่มี และถ้าเครื่องไม่มี `/var/log/auth.log` จะสลับไปใช้ `--journal` (`systemd-journald`) ให้อัตโนมัติ

บนเครื่องนักพัฒนา หรือที่อื่นที่มี Rust:

```bash
cargo install --git https://github.com/dek1billiontoken/redguard --locked
```

pre-commit hook ตรวจไฟล์ที่ stage แบบ offline ในตัว (`check-ci` สำหรับ GitHub Actions workflow และเตือน lockfile ที่มี install script/ไม่ pin เวอร์ชัน) และเรียก [reddog](https://github.com/dek1billiontoken/reddog) สำหรับสแกนโค้ด/secret ถ้าเครื่องไม่มี `reddog` จะเตือนและข้ามส่วนของ reddog (ใส่ `--strict` เพื่อบล็อกแทน) แต่ถ้า workflow มีความเสี่ยง HIGH จะยังบล็อกทันที

## ตัวอย่าง

```bash
redguard hook install                      # ใน repo ของคุณ
redguard hook baseline                     # repo เดิมที่มีปัญหาอยู่แล้ว: บันทึกไว้ ให้บล็อกเฉพาะของใหม่ (commit ไฟล์ .redguard/reddog-baseline.json)
redguard check-pkg pip reqeusts            # BLOCK: เลียนแบบ "requests"
redguard check-lock                        # ทุกเวอร์ชันใน lock file ของโปรเจกต์
redguard check-ci                          # workflow ใน .github/workflows
sudo redguard doctor                       # ตรวจเครื่อง: SSH, fail2ban, firewall, อัปเดต, พอร์ตที่เปิด
sudo redguard fim init --baseline /var/lib/redguard/fim.json /etc
sudo redguard fim check --baseline /var/lib/redguard/fim.json
sudo redguard ssh-watch --log /var/log/auth.log

# ลงมือหยุดการโจมตี (ลอง --dry-run ก่อน)
sudo redguard ssh-watch --log /var/log/auth.log --enforce --allow 10.0.0.0/8
sudo redguard web-watch --log /var/log/nginx/access.log --enforce
sudo redguard fim check --baseline /var/lib/redguard/fim.json --enforce

# เฝ้าแบบ real-time พร้อมแจ้งเตือน webhook (รองรับ Slack/Discord/JSON) และโหมด --journal สำหรับ SSH
sudo redguard web-watch --log /var/log/nginx/access.log --follow --enforce --strict-ai --honeypot-path /swagger-internal.json --webhook https://hooks.example.com/...
sudo redguard ssh-watch --journal --follow --enforce
sudo redguard fim watch --baseline /var/lib/redguard/fim.json --enforce
sudo redguard proc-watch --follow --enforce

# หน้าเว็บ dashboard (เปิดจากเครื่องตัวเองผ่าน SSH tunnel; เพิ่ม --fim-baseline / --web-root เพื่อแสดงการ์ด FIM และ web shell)
sudo redguard web --fim-baseline /var/lib/redguard/fim.json --web-root /var/www/html
ssh -L 8765:127.0.0.1:8765 you@server     # รันบนเครื่องคุณ แล้วเปิด http://127.0.0.1:8765

# แบน / ปลดแบน / ดูรายการ
sudo redguard ban 203.0.113.9 --reason "เจอในรายงาน"
sudo redguard bans
sudo redguard unban 203.0.113.9
```

worm ที่ระบาดใน npm และ PyPI ปี 2025–2026 ขโมย token ของผู้ดูแลแพ็กเกจดังแล้วปล่อยเวอร์ชันที่ฝังมัลแวร์ ใครติดตั้งในช่วงไม่กี่ชั่วโมงก่อนถูกจับได้ก็โดน `check-lock` จึงบล็อกเวอร์ชันที่ออกไม่ถึง `--min-age` (ค่าเริ่มต้น `3d`) ทุกตัวใน lock file รวมถึง dependency ทางอ้อม ถ้าต้องใช้เวอร์ชันใหม่ด่วน (เช่นแพตช์ความปลอดภัย) ใส่ `--allow-new <ชื่อ>` หรือ `--allow-new '@scope/*'` ควรรันใน CI ก่อน `npm ci` ส่วน `--offline` ไม่ต่อเน็ตเลย เช็กได้แค่ install script และบรรทัดที่ไม่ pin เวอร์ชัน อายุเวอร์ชันเช็กได้เฉพาะ npm และ PyPI

`doctor` อ่านอย่างเดียว ไม่แก้ config และไม่ต่อเน็ต บอกวิธีแก้ทุกข้อที่เจอ เช่น Redis/MongoDB/MySQL ที่ฟังทุก interface (โดนยึดบ่อยที่สุด), root login ด้วยรหัสผ่าน, ไม่มี jail `sshd`/`redguard` ทำให้ `--enforce` แบนไม่ได้ ควรรันด้วย `sudo` ไม่งั้นบางข้อเช็กไม่ได้ (แสดงเป็น `skip` และ exit 3)

หน้าเว็บ `redguard web` ฟังเฉพาะ `127.0.0.1` เพื่อความปลอดภัย ให้เปิดผ่าน SSH tunnel หรือ reverse proxy ที่เป็น HTTPS (ใส่ `--host ชื่อโดเมน`) เข้าสู่ระบบด้วยโทเค็นใน `/etc/redguard/web.token` (สร้างให้อัตโนมัติ ดูด้วย `sudo cat`) ทุกการแบนผ่าน fail2ban ลง audit log และไม่แบน IP ใน allowlist หรือ IP ที่คุณใช้เปิดหน้าเว็บอยู่ ใส่ `--read-only` ถ้าอยากให้ดูได้อย่างเดียว ข้อความจากผู้โจมตี (เช่น `<script>`) แสดงเป็นตัวอักษรเท่านั้น ไม่ถูกรัน

`web-watch` แบน IP ทันทีตั้งแต่คำขอแรกที่เรียก script ในโฟลเดอร์อัปโหลดแล้วได้คำตอบ 2xx (แปลว่ามี web shell ทำงานอยู่) และแบน IP ที่ยิงคำขอที่ไม่ใช่ไฟล์ asset เกิน 50 ครั้งใน 10 วินาที ซึ่งเป็นพฤติกรรมของเครื่องมือโจมตีอัตโนมัติอย่าง ARTEX ที่มักเปลี่ยน User-Agent หลบ ถ้าเว็บถูก search engine ไล่เก็บข้อมูลเร็ว ให้ใส่ช่วง IP ของ crawler ใน `--allow` หรือเพิ่ม `--burst-threshold`

หา web shell บนดิสก์ด้วย `sudo redguard webshell-scan /var/www` คำสั่งนี้ไม่แก้ไฟล์ แค่พิมพ์คำสั่ง `chmod 000` ให้ตรวจก่อนรันเอง ทดสอบกับไฟล์ PHP จริง 2,216 ไฟล์ (WordPress, phpMyAdmin, Roundcube) แล้วไม่มีการแจ้งผิด

`web-watch` และ `ban` ต้องใช้ fail2ban jail ชื่อ `redguard` ที่บล็อกทุกพอร์ต (jail `sshd` บล็อกแค่พอร์ต 22) ดูวิธีตั้งที่หัวข้อ "fail2ban jail" ใน README.md

ถ้าเว็บอยู่หลัง CDN หรือ reverse proxy ต้องตั้ง nginx ให้ log IP จริงของผู้ใช้ (`set_real_ip_from`, `real_ip_header`) และใส่ช่วง IP ของ proxy ใน `--allow` ไม่งั้นอาจแบน IP ของ CDN เอง

ตัวกันพลาดของ `--enforce`: ไม่แตะ IP ใน allowlist (loopback, session SSH ที่รัน redguard อยู่, และ `--allow`), แบนผ่าน fail2ban จึงหมดอายุเองตาม `bantime`, process ถูก freeze ด้วย SIGSTOP เป็นค่าเริ่มต้น (สั่ง `kill -CONT` ให้ทำงานต่อได้, ใส่ `--signal kill` เพื่อฆ่าทิ้ง), ไม่แตะ PID 1, ทุก action ลง audit log พร้อมคำสั่ง undo และถ้าเปิด log ไม่ได้จะไม่ทำอะไรเลย

exit code: 0 ปกติ, 1 บล็อกหรือพบสิ่งผิดปกติ, 3 error หรือเช็กไม่ครบ (เช่นต่อ OSV ไม่ได้ ไม่นับว่าผ่าน)

รายละเอียดทั้งหมดดูที่ [README.md](README.md)
