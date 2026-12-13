# Deploy บน Vercel

โครงสร้างบน Vercel: ไฟล์ใน `frontend/` ถูกเสิร์ฟโดย CDN (พร้อม security headers จาก `vercel.json`) ส่วนทุกอย่างใต้ `/api` วิ่งผ่านฟังก์ชัน `api/index.js` (Express ตัวเดิม) ข้อมูลอยู่ที่ Turso

> ระบบนี้ผ่านเทสต์จำลองสภาพแวดล้อม serverless ในเครื่อง (handler, CSP, rate limit ข้าม instance, cron) แต่ยังไม่เคย deploy บน Vercel จริง รอบแรกให้ทดสอบตามรายการท้ายเอกสาร

## ก่อน deploy

1. **หมุน Turso token** ถ้าเคยส่งไฟล์ `.env` ให้ใคร: `turso db tokens create <ชื่อฐานข้อมูล>`
2. **ใช้โดเมนของตัวเอง** (หรืออย่างน้อยโดเมน production ที่คงที่) แล้วตั้ง `APP_ORIGIN` เป็นที่อยู่นั้นพอดี เช่น `https://vault.example.com`
   - API ปฏิเสธคำขอที่ `Origin` ไม่ตรงกับค่านี้ (กัน CSRF) ดังนั้น **หน้า Preview ที่ URL ต่างออกไปจะล็อกอินไม่ได้** ซึ่งเป็นพฤติกรรมที่ตั้งใจ
   - Passkey ผูกกับโดเมน ถ้าเปลี่ยนโดเมนภายหลัง Passkey เดิมจะใช้ไม่ได้ (Master Password และ Recovery Key ยังใช้ได้)
3. **สร้างบัญชีผู้ใช้จากเครื่องของคุณ** (Vercel รันสคริปต์ setup แบบโต้ตอบไม่ได้) โดยชี้ `.env` ในเครื่องไปที่ Turso production แล้วรัน `npm run setup` จดหรือพิมพ์ Recovery Key ที่แสดงครั้งเดียวเก็บไว้

## ตั้งค่า Environment Variables (Project Settings > Environment Variables)

| ตัวแปร | ค่า |
|---|---|
| `TURSO_DATABASE_URL` | `libsql://...turso.io` |
| `TURSO_AUTH_TOKEN` | token ใหม่ |
| `SESSION_PEPPER` | ผลจาก `npm run gen:pepper` (อย่าใช้ซ้ำกับตัวอื่น) |
| `APP_ORIGIN` | `https://โดเมนของคุณ` |
| `CRON_SECRET` | สุ่มอย่างน้อย 16 ตัวอักษร (ให้ Vercel Cron เรียกล้างข้อมูลรายวัน) |
| `SENTRY_DSN` | ไม่บังคับ |

`SETUP_CONFIRMATION` ใช้เฉพาะตอนรัน setup ในเครื่อง ไม่ต้องใส่บน Vercel

## Deploy

```bash
npm i -g vercel
vercel            # เชื่อมโปรเจกต์ครั้งแรก (Framework: Other)
vercel --prod
```
`vercel.json` ตั้งไว้ให้แล้ว: ไม่มี build step, output คือ `frontend/`, rewrite `/api/*` ไปที่ฟังก์ชัน, header CSP/HSTS/อื่น ๆ สำหรับไฟล์ static, และ Cron เรียก `/api/cron/housekeeping` ทุกวันเวลา 03:00 UTC

## สิ่งที่ปรับให้เหมาะกับ serverless

- เปลี่ยนการแฮชรหัสผ่านเข้าสู่ระบบเป็น WebAssembly (hash-wasm) ไม่มีโมดูล native ให้พังตอน build รูปแบบแฮชเป็นมาตรฐานเดิม บัญชีเดิมล็อกอินได้ต่อ
- Rate limit ที่สำคัญ (login, 2FA, Passkey, เปลี่ยนรหัส) เก็บตัวนับในฐานข้อมูล ใช้ร่วมกันทุก instance
- งานล้าง session/log/ตัวนับที่หมดอายุ ย้ายจากตัวตั้งเวลาในโปรเซสมาเป็น Vercel Cron
- ขนาดคำขอใหญ่สุดปรับเป็น 4 MB ให้ต่ำกว่าเพดาน 4.5 MB ของ Vercel (ไฟล์แนบ ≤ 1 MB, นำเข้า/กู้คืนส่งเป็นชุดย่อย)
- ตัวอ่านไฟล์ฐานข้อมูล `file:` ใช้บน Vercel ไม่ได้ (ระบบไฟล์เป็นแบบอ่านอย่างเดียว) ต้องใช้ Turso

## รายการทดสอบหลัง deploy ครั้งแรก

1. เปิด `https://โดเมน/api/health` ต้องได้ `{"ok":true,...,"db":"up"}`
2. ตรวจ header ของหน้าแรก (DevTools > Network) ต้องมี `Content-Security-Policy` และ `Strict-Transport-Security`
3. ล็อกอิน ปลดล็อก เพิ่มรายการ รีเฟรชแล้วรายการยังอยู่
4. ลองกรอกรหัสผิดหลายครั้ง ต้องถูกจำกัด (ตอบ 429)
5. สร้าง/ทดสอบ Passkey และสำรอง-กู้คืนไฟล์ 1 รอบ
6. ที่ Vercel > Project > Cron Jobs กดรัน `/api/cron/housekeeping` ต้องได้ `ok: true`
7. ดู Logs ของฟังก์ชันว่าไม่มีข้อความ "startup failed"

## ข้อจำกัดบนแผน Hobby

ฟังก์ชันมีเวลาจำกัด (ตั้งไว้ 30 วินาที) และ Cron รันได้วันละครั้ง ซึ่งเพียงพอสำหรับงานนี้ cold start ครั้งแรกอาจช้าประมาณ 1 ถึง 2 วินาทีเพราะต้องโหลด WebAssembly และตรวจ migration
