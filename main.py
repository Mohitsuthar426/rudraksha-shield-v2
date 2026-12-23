import os
import re
from urllib.parse import urlparse
import httpx
from fastapi import FastAPI, Request, Query, BackgroundTasks
from fastapi.responses import HTMLResponse, PlainTextResponse, JSONResponse

app = FastAPI(title="Rudraksha Shield AI")

WA_GRAPH_VERSION = os.getenv("WA_GRAPH_VERSION", "v25.0").strip()
WA_VERIFY_TOKEN = os.getenv("WA_VERIFY_TOKEN", "rudraksha_verify_123").strip()

SUSPICIOUS_URL_WORDS = (
    "kyc", "challan", "rto", "reward", "bonus", "gift", "claim",
    "verify", "login", "bank", "upi", "refund", "apk", "update", "free"
)
SUSPICIOUS_TLDS = (".xyz", ".top", ".click", ".zip", ".buzz", ".shop", ".vip", ".icu", ".loan", ".info")
SUSPICIOUS_APK_WORDS = (
    "rto", "challan", "kyc", "pmkisan", "kisan", "yojana", "loan", "upi",
    "bank", "sbi", "hdfc", "icici", "electricity", "bill", "mod", "crack",
    "hack", "free", "bonus", "lottery", "wedding", "invite", "card", "update"
)


@app.get("/")
def health():
    return {"status": "ok", "service": "Rudraksha Shield AI"}


@app.get("/privacy", response_class=HTMLResponse)
def privacy_policy():
    return """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Privacy Policy - Rudraksha Shield AI</title></head>
<body style="font-family:sans-serif;max-width:700px;margin:40px auto;padding:0 16px;line-height:1.6">
<h1>Privacy Policy - Rudraksha Shield AI</h1>
<p>Last updated: December 23, 2026</p>
<p>Rudraksha Shield AI is a cybersecurity scanning bot that analyzes user-submitted links and APK filenames/files for scam, phishing, and malware signals.</p>
<h2>Data We Process</h2>
<ul>
<li>Messages, URLs, and APK files voluntarily sent to our WhatsApp bot.</li>
<li>Sender phone number only to deliver the scan report.</li>
</ul>
<h2>Zero-Storage Approach</h2>
<p>Submitted items are analyzed temporarily and are not sold or shared with third parties for advertising.</p>
<h2>Contact &amp; Data Deletion</h2>
<p>For questions or data deletion requests, email: <a href="mailto:mohitbuildweb@gmail.com">mohitbuildweb@gmail.com</a></p>
</body></html>"""


@app.get("/webhook")
def verify_webhook(
    hub_mode: str = Query(default="", alias="hub.mode"),
    hub_verify_token: str = Query(default="", alias="hub.verify_token"),
    hub_challenge: str = Query(default="", alias="hub.challenge"),
):
    if hub_mode == "subscribe" and hub_verify_token == WA_VERIFY_TOKEN:
        return PlainTextResponse(content=hub_challenge, status_code=200)
    return PlainTextResponse(content="Forbidden", status_code=403)


def analyze_url(url: str) -> str:
    raw = url if re.match(r"^https?://", url, re.I) else "http://" + url
    parsed = urlparse(raw)
    host = (parsed.hostname or "").lower()
    path = (parsed.path or "").lower()
    full = f"{host}{path}"
    score = 0
    reasons = []

    if not url.lower().startswith("https://"):
        score += 20
        reasons.append("HTTPS nathi (unsecured HTTP link)")
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        score += 45
        reasons.append("Direct IP address vapryu chhe")
    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        score += 30
        reasons.append("High-risk domain extension")
    if any(w in full for w in ("bit.ly", "tinyurl", "rb.gy", "is.gd", "shorturl", "t.co")):
        score += 25
        reasons.append("Shortened link chhe (real website chhupayeli chhe)")
    if host.count("-") >= 2 or len(host) > 35:
        score += 20
        reasons.append("Suspicious/long domain format")
    hits = [w for w in SUSPICIOUS_URL_WORDS if w in full]
    if hits:
        score += min(40, len(hits) * 15)
        reasons.append(f"Scam keywords: {', '.join(hits[:4])}")
    if path.endswith(".apk"):
        score += 45
        reasons.append("Direct APK download link chhe")

    score = min(100, score)
    level = "HIGH RISK (DANGER)" if score >= 60 else "MEDIUM RISK (CAUTION)" if score >= 30 else "LOW RISK (NO MAJOR RED FLAGS)"
    note = "\n".join(f"- {r}" for r in reasons) if reasons else "- Koi obvious red flag na malyu (chhata unknown link par OTP/UPI na nakhso)."
    return (
        f"*Rudraksha Shield AI - Link Scan*\n"
        f"Link: {url}\n"
        f"Risk: *{level}* ({score}/100)\n"
        f"{note}"
    )


def analyze_apk_name(filename: str) -> str:
    low = filename.lower()
    score = 35
    reasons = ["WhatsApp par aaveli APK file sidhi install karvi risky hoy chhe"]
    hits = [w for w in SUSPICIOUS_APK_WORDS if w in low]
    if hits:
        score += min(60, len(hits) * 20)
        reasons.append(f"Suspicious APK naam: {', '.join(hits[:4])}")
    if re.search(r"\.(pdf|jpg|png|doc)\.apk$", low):
        score += 40
        reasons.append("Double extension trick (.pdf.apk / .jpg.apk)")

    score = min(100, score)
    level = "HIGH RISK (DANGER)" if score >= 60 else "MEDIUM RISK (CAUTION)"
    note = "\n".join(f"- {r}" for r in reasons)
    return (
        f"*Rudraksha Shield AI - APK Check*\n"
        f"File: {filename}\n"
        f"Risk: *{level}* ({score}/100)\n"
        f"{note}\n"
        f"Advice: Official Play Store sivay APK install na karso."
    )


async def send_whatsapp_text(to_number: str, text: str):
    token = os.getenv("WA_TOKEN", "").strip()
    phone_id = os.getenv("WA_PHONE_NUMBER_ID", "").strip()
    version = os.getenv("WA_GRAPH_VERSION", WA_GRAPH_VERSION).strip()
    if not token or not phone_id:
        print("ERROR: WA_TOKEN or WA_PHONE_NUMBER_ID missing", flush=True)
        return
    api_url = f"https://graph.facebook.com/{version}/{phone_id}/messages"
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    payload = {
        "messaging_product": "whatsapp",
        "to": to_number,
        "type": "text",
        "text": {"body": text},
    }
    async with httpx.AsyncClient(timeout=15) as client:
        resp = await client.post(api_url, headers=headers, json=payload)
        print(f"SEND status={resp.status_code} body={resp.text[:300]}", flush=True)


async def process_webhook(data: dict):
    try:
        for entry in data.get("entry", []):
            for change in entry.get("changes", []):
                value = change.get("value", {})
                for msg in value.get("messages", []):
                    sender = msg.get("from", "")
                    mtype = msg.get("type", "")
                    if not sender:
                        continue

                    if mtype == "text":
                        body = msg.get("text", {}).get("body", "").strip()
                        urls = re.findall(r"(https?://[^\s]+)", body, re.I)
                        if urls:
                            reply = analyze_url(urls[0])
                        elif body.lower() in ("hi", "hello", "hey", "start", "menu", "help"):
                            reply = (
                                "*Rudraksha Shield AI Ready!*\n"
                                "Mane niche mathi kai pan moklo:\n"
                                "1) Koi pan suspicious *link (URL)*\n"
                                "2) Koi pan *.apk file* (as document)\n\n"
                                "Hu turant risk score ane safety report aapish."
                            )
                        else:
                            reply = (
                                "Scan karva mate mane koi *https://... link* "
                                "athva *.apk file* moklo (menu mate *Hi* lakho)."
                            )
                        await send_whatsapp_text(sender, reply)

                    elif mtype == "document":
                        fname = msg.get("document", {}).get("filename", "unknown_file")
                        if fname.lower().endswith(".apk"):
                            reply = analyze_apk_name(fname)
                        else:
                            reply = f"File mali: {fname}\nHaal hu *links (URLs)* ane *.apk files* scan karu chhu."
                        await send_whatsapp_text(sender, reply)

                    else:
                        await send_whatsapp_text(sender, "Haal hu text *links (URLs)* ane *.apk files* check karu chhu. Menu mate *Hi* lakho.")
    except Exception as e:
        print(f"WEBHOOK_ERROR: {e}", flush=True)


@app.post("/webhook")
async def receive_webhook(request: Request, background_tasks: BackgroundTasks):
    try:
        data = await request.json()
    except Exception:
        return JSONResponse({"status": "ignored"}, status_code=200)
    print(f"INCOMING: {str(data)[:400]}", flush=True)
    background_tasks.add_task(process_webhook, data)
    return JSONResponse({"status": "ok"}, status_code=200)
