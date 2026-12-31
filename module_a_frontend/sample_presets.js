// sample_presets.js - Ready-to-click example messages written in plain words.

window.SAMPLE_PRESETS = [
  {
    id: "kyc_phishing",
    label: "1. Fake Bank Message",
    source_type: "sms",
    text: "URGENT: Your SBI bank account will be blocked today! Update your k.y.c immediately at http://bit.ly/sbi-kyc-update or share OTP."
  },
  {
    id: "hinglish_extortion",
    label: "2. Blackmail Message",
    source_type: "whatsapp",
    text: "Mere paas tumhare private video hain. Agar 24 ghante mein paise nahi diye toh viral kar dunga."
  },
  {
    id: "suspicious_link",
    label: "3. Suspicious Link",
    source_type: "url",
    text: "Claim your free gift now: https://paypa1-secure-login.xyz/verify and https://example.work"
  },
  {
    id: "critical_bomb",
    label: "4. Bomb Threat (Emergency)",
    source_type: "sms",
    text: "There is a bomb planted in the main building. It will blast at 5 PM."
  },
  {
    id: "upi_fraud",
    label: "5. Fake Electricity Bill",
    source_type: "sms",
    text: "Dear customer, your electricity bill is unpaid and power cut tonight at 9:30 PM. Enter UPI PIN to receive refund and verify payment."
  }
];
