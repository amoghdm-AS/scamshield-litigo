# 🛡️ ScamShield

A community cybersecurity web app designed to help ordinary people in India — shopkeepers, parents, and students — spot digital scams before clicking a link, sharing an OTP, or scanning a fake UPI QR code.

---

## Problem Statement

Digital payment adoption (UPI, SMS banking, WhatsApp) in India has grown rapidly, bringing a surge in social-engineering scams targeting non-technical users: fake KYC/PAN/Aadhaar updates, BESCOM/electricity disconnection threats, "digital arrest" impersonation calls, fake part-time job offers, customs parcel fees, AnyDesk/APK screen-sharing traps, and tampered UPI QR codes. Most security tools are English-only, complex, or give opaque verdicts without explaining *why* a message is dangerous.

**ScamShield** provides a simple, large-print, bilingual (**English + ಕನ್ನಡ**) interface with transparent, human-readable explanations and zero data storage.

---

## How Detection Works

ScamShield uses a **transparent weighted rule engine** (`detector.py`) rather than a black-box ML model so every verdict can be explained clearly:

1. **Weighted Text Rules (10 Scam Categories)**:
   - KYC / PAN / Aadhaar updates (`+3`)
   - OTP / PIN / CVV / password requests (`+4`)
   - Account / SIM / UPI block threats (`+3`)
   - Urgency & deadline pressure (`+2`)
   - Lottery / prize / cashback lures (`+3`)
   - Electricity / BESCOM disconnection threats (`+4`)
   - Fake part-time / work-from-home jobs (`+3`)
   - Parcel / customs fee demands (`+3`)
   - Police / CBI / "digital arrest" intimidation (`+4`)
   - Remote-access apps (AnyDesk, TeamViewer) or `.apk` installs (`+4`)
   - Includes **English**, **Kannada** (substring matching to handle Kannada vowel signs cleanly), and **Kanglish/Hinglish** patterns.
   - Each rule returns a machine-readable `reason_key`, which `translations.py` renders in English or Kannada.

2. **URL Inspection**:
   - Flags link shorteners (`bit.ly`, `tinyurl.com`, etc.), risky TLDs (`.xyz`, `.top`, `.click`, etc.), raw IP hosts, plain `http://` links, and **brand impersonation** (e.g., `sbi-kyc-update.xyz` vs. official `onlinesbi.sbi`).

3. **Verdict Thresholds**:
   - `score >= 6` → **Likely Scam**
   - `score >= 3` → **Suspicious**
   - `score < 3` → **Looks Safe**

4. **UPI QR Verification**:
   - Uses OpenCV (`cv2.QRCodeDetector`) with a grayscale + 2× upscale fallback for blurry photos.
   - Parses `upi://` fields (`pa`, `pn`, `am`, `tn`) and warns if the payee name is missing, a fixed amount is embedded, or a personal UPI ID is used when *"I'm paying a shop/business"* is checked.
   - Non-UPI QR codes are inspected with the URL analyzer.

5. **Optional VirusTotal Check**:
   - If `VIRUSTOTAL_API_KEY` is set in `.env`, URLs are checked against VirusTotal API v3 with in-memory caching to respect free-tier limits. Works 100% offline if no key is provided.

---

## How to Run Locally

```bash
cd scamshield
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# (or CMD: .venv\Scripts\activate.bat | macOS/Linux: source .venv/bin/activate)

pip install -r requirements.txt
```

Optional VirusTotal setup:
```bash
cp .env.example .env
# Add your VIRUSTOTAL_API_KEY inside .env
```

### Windows Tesseract OCR Setup (for Screenshot Reading)
1. Download the Tesseract installer for Windows from **UB Mannheim** (`https://github.com/UB-Mannheim/tesseract/wiki`).
2. During installation, expand **Additional language data (download)** and tick **Kannada (`kan`)**.
3. Install to the default folder (`C:\Program Files\Tesseract-OCR\tesseract.exe`) or set `TESSERACT_CMD` in `.env` / environment variables.

Run the Streamlit app:
```bash
streamlit run app.py
```

Run unit tests:
```bash
pytest tests/test_detector.py -v
```

Run evaluation on the stratified 70/30 dataset split:
```bash
python evaluate.py
```

---

## Deploying to Streamlit Community Cloud

1. Push the `scamshield/` directory to a GitHub repository.
2. Go to [share.streamlit.io](https://share.streamlit.io) and sign in with GitHub.
3. Click **New app**, select your repository/branch, and set **Main file path** to `scamshield/app.py`.
4. (Optional) Under **Advanced settings → Secrets**, add:
   ```toml
   VIRUSTOTAL_API_KEY = "your_key_here"
   ```
5. Click **Deploy**. `requirements.txt` uses `opencv-python-headless` so no system X11/ZBar libraries are needed.

---

## Future Scope

- **Lightweight ML Classifier**: Combine the weighted rule engine with a TF-IDF + Logistic Regression / IndicBERT model trained on regional scam datasets while keeping rule explanations visible.
- **Browser Extension**: Warn users directly inside Gmail, WhatsApp Web, and banking pages before clicking suspicious links.
- **WhatsApp / Telegram Bot**: Allow elders and shopkeepers to forward suspicious messages or QR photos directly to a ScamShield bot for instant bilingual replies.
