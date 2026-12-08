<h1 align="center">redguard</h1>

<p align="center">
  <a href="README.md">English</a> · <b>ภาษาไทย</b>
</p>

<p align="center">
  กันช่องโหว่ไม่ให้เข้ามาตอนพัฒนา และแจ้งเตือนเมื่อเครื่องที่รันอยู่ดูเหมือนถูกโจมตี<br>
  ตัวป้องกันคู่กับ <a href="https://github.com/dek1billiontoken/reddog">reddog</a> ที่เป็นตัวค้นหาช่องโหว่
</p>

---

reddog หาสิ่งที่ผิดอยู่แล้ว ส่วน redguard กันของใหม่ไม่ให้หลุดเข้ามา และบอกเมื่อมีสัญญาณการโจมตี ส่วนที่ทำงานบนเครื่องจริง **แจ้งเตือนเป็นค่าเริ่มต้น** ถ้าใส่ `--enforce` จะลงมือเอง: `ssh-watch` แบน IP ผ่าน fail2ban และ `fim check` หยุด process ที่รันไฟล์ที่ถูกเพิ่มหรือแก้ redguard ไม่แก้หรือลบไฟล์

| คำสั่ง | ช่วง | ทำอะไร | บล็อกไหม |
| --- | --- | --- | --- |
| `redguard hook install` | พัฒนา | ติดตั้ง pre-commit hook สแกนเฉพาะไฟล์ที่ stage ด้วย reddog แบบ offline | บล็อก commit ที่เพิ่ม secret หรือช่องโหว่ระดับสูง |
| `redguard check-pkg <eco> <ชื่อ>` | พัฒนา | ก่อนติดตั้งแพ็กเกจ เช็กมัลแวร์ (OSV `MAL-*`) ชื่อเลียนแบบแพ็กเกจดัง และ CVE | exit 1 เมื่อเป็นมัลแวร์หรือชื่อเลียนแบบ |
| `redguard fim init` / `fim check` | รันจริง | จด hash ของไฟล์สำคัญ แล้วตรวจว่ามีอะไรถูกแก้ เพิ่ม หรือลบ | ใส่ `--enforce`: หยุด (หรือ kill) process ที่รันไฟล์ที่ถูกเพิ่ม/แก้ |
| `redguard ssh-watch` | รันจริง | นับการ login SSH ล้มเหลวต่อ IP จาก auth log | ใส่ `--enforce`: แบน IP ผ่าน fail2ban |

## ติดตั้ง

```bash
cargo install --git https://github.com/dek1billiontoken/redguard --locked
```

pre-commit hook ต้องมี [reddog](https://github.com/dek1billiontoken/reddog) อยู่ใน `PATH` ถ้าไม่มีจะเตือนแล้วปล่อยผ่าน (ใส่ `--strict` เพื่อให้บล็อกแทน)

## ตัวอย่าง

```bash
redguard hook install                      # ใน repo ของคุณ
redguard check-pkg pip reqeusts            # BLOCK: เลียนแบบ "requests"
sudo redguard fim init --baseline /var/lib/redguard/fim.json /etc
sudo redguard fim check --baseline /var/lib/redguard/fim.json
sudo redguard ssh-watch --log /var/log/auth.log

# ลงมือหยุดการโจมตี (ลอง --dry-run ก่อน)
sudo redguard ssh-watch --log /var/log/auth.log --enforce --allow 10.0.0.0/8
sudo redguard fim check --baseline /var/lib/redguard/fim.json --enforce
```

ตัวกันพลาดของ `--enforce`: ไม่แตะ IP ใน allowlist (loopback, session SSH ที่รัน redguard อยู่, และ `--allow`), แบนผ่าน fail2ban จึงหมดอายุเองตาม `bantime`, process ถูก freeze ด้วย SIGSTOP เป็นค่าเริ่มต้น (สั่ง `kill -CONT` ให้ทำงานต่อได้, ใส่ `--signal kill` เพื่อฆ่าทิ้ง), ไม่แตะ PID 1, ทุก action ลง audit log พร้อมคำสั่ง undo และถ้าเปิด log ไม่ได้จะไม่ทำอะไรเลย

exit code: 0 ปกติ, 1 บล็อกหรือพบสิ่งผิดปกติ, 3 error หรือเช็กไม่ครบ (เช่นต่อ OSV ไม่ได้ ไม่นับว่าผ่าน)

รายละเอียดทั้งหมดดูที่ [README.md](README.md)
