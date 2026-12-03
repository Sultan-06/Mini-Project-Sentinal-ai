export const MESSAGE_EXAMPLES = {
  otp: "URGENT: Your bank account will be blocked in 2 hours because your KYC is expired. Click http://bank-kyc-update-now.xyz immediately and share your OTP to keep your account active.",
  prize: "Congratulations! Your mobile number won Rs. 5,00,000 in our Lucky Draw! To claim your prize today, send a small processing fee of Rs. 999 via UPI before midnight.",
  delivery: "Hi! Your package from BlueDart (#BD847291) is out for delivery today between 2:00 PM and 5:00 PM. No payment is required at the door.",
};

export const LINK_EXAMPLES = {
  bank: "http://secure-hdfc-bank-verify.xyz/login?confirm=account",
  short: "https://bit.ly/claim-reward-gift-now",
  wiki: "https://en.wikipedia.org/wiki/Internet_safety",
};

function clampConfidence(value) {
  const num = Math.round(Number(value));
  if (Number.isNaN(num)) return 0;
  return Math.min(100, Math.max(0, num));
}

export function mapMessageApiResult(data, originalText) {
  const verdict = data?.verdict;
  const statusMap = {
    safe: {
      status: "safe",
      title: "Looks Safe",
      subtitle: "No obvious scam patterns or manipulative urgency were detected in this message.",
    },
    suspicious: {
      status: "caution",
      title: "Be Careful",
      subtitle: "Some signals in this message look unusual and worth double-checking before you act.",
    },
    fraud: {
      status: "danger",
      title: "Likely a Scam",
      subtitle: "This message shows strong warning signs commonly used in scams or phishing.",
    },
  };
  const meta = statusMap[verdict] || statusMap.suspicious;

  return {
    type: "message",
    status: meta.status,
    title: meta.title,
    subtitle: meta.subtitle,
    confidence: clampConfidence(data?.confidence),
    originalText,
    reasons: Array.isArray(data?.reasons) ? data.reasons : [],
    advice: typeof data?.advice === "string" ? data.advice : "",
  };
}

export function mapLinkApiResult(data, originalUrl) {
  const verdict = data?.verdict;
  const statusMap = {
    safe: {
      status: "safe",
      title: "Looks Safe",
      subtitle: "No obvious phishing indicators were found in this web address.",
    },
    suspicious: {
      status: "caution",
      title: "Be Careful",
      subtitle: "This link has some warning signs — verify the sender before opening it.",
    },
    fraud: {
      status: "danger",
      title: "Likely a Scam Link",
      subtitle: "This link shows strong signs of phishing or brand impersonation.",
    },
  };
  const meta = statusMap[verdict] || statusMap.suspicious;

  let realDomain = originalUrl.trim();
  try {
    const normalized = /^https?:\/\//i.test(realDomain) ? realDomain : `http://${realDomain}`;
    realDomain = new URL(normalized).hostname.toLowerCase();
  } catch {
    // Keep trimmed input if URL cannot be parsed client-side
  }

  return {
    type: "link",
    status: meta.status,
    title: meta.title,
    subtitle: meta.subtitle,
    confidence: clampConfidence(data?.confidence),
    originalUrl: originalUrl.trim(),
    realDomain,
    reasons: Array.isArray(data?.reasons) ? data.reasons : [],
    advice: typeof data?.advice === "string" ? data.advice : "",
  };
}

export function mapImageApiResult(data, imageUrl, fileName) {
  const verdict = data?.verdict;
  const statusMap = {
    real: {
      status: "safe",
      title: "No Obvious Manipulation Found",
      subtitle: "No obvious signs of AI generation or manipulation were found in this image.",
      advice: "Automated checks cannot prove an image is authentic. Still verify the source and context before trusting or sharing it.",
    },
    uncertain: {
      status: "caution",
      title: "Uncertain — Worth Double-Checking",
      subtitle: "Some visual or metadata signals are inconclusive or suggest possible editing.",
      advice: "Ask where this photo originally came from before trusting it for anything important.",
    },
    likely_fake: {
      status: "danger",
      title: "Likely AI-Generated or Manipulated",
      subtitle: "This image shows strong signs of AI generation, compositing, or manipulation.",
      advice: "Treat this image with caution and avoid sharing it as real proof. If it was sent to verify identity, ask for a live video call.",
    },
  };
  const meta = statusMap[verdict] || statusMap.uncertain;

  return {
    type: "photo",
    status: meta.status,
    title: meta.title,
    subtitle: meta.subtitle,
    confidence: clampConfidence(data?.confidence),
    imageUrl,
    fileName,
    reasons: Array.isArray(data?.reasons) ? data.reasons : [],
    advice: meta.advice,
  };
}

export function dataUrlToFile(dataUrl, fileName) {
  const [header, base64] = dataUrl.split(",");
  const mimeMatch = header.match(/data:([^;]+);base64/);
  const mime = mimeMatch ? mimeMatch[1] : "image/png";
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new File([bytes], fileName, { type: mime });
}

export function generateSamplePhotoCanvas(type) {
  const canvas = document.createElement("canvas");
  canvas.width = 640;
  canvas.height = 440;
  const ctx = canvas.getContext("2d");
  if (type === "real") {
    const sky = ctx.createLinearGradient(0, 0, 0, 275);
    sky.addColorStop(0, "#7FB3D5");
    sky.addColorStop(0.55, "#D4E6F1");
    sky.addColorStop(1, "#FDEBD0");
    ctx.fillStyle = sky;
    ctx.fillRect(0, 0, 640, 275);
    const sun = ctx.createRadialGradient(470, 125, 10, 470, 125, 95);
    sun.addColorStop(0, "rgba(255,251,235,.95)");
    sun.addColorStop(1, "rgba(254,240,138,0)");
    ctx.fillStyle = sun;
    ctx.fillRect(375, 30, 190, 190);
    ctx.fillStyle = "#85929E";
    ctx.beginPath();
    ctx.moveTo(0,275); ctx.lineTo(130,170); ctx.lineTo(265,235); ctx.lineTo(410,145); ctx.lineTo(560,225); ctx.lineTo(640,190); ctx.lineTo(640,275); ctx.closePath(); ctx.fill();
    ctx.fillStyle = "#52796F";
    ctx.beginPath();
    ctx.moveTo(0,310); ctx.quadraticCurveTo(180,215,360,290); ctx.quadraticCurveTo(510,250,640,285); ctx.lineTo(640,340); ctx.lineTo(0,340); ctx.closePath(); ctx.fill();
    const lake = ctx.createLinearGradient(0,310,0,440);
    lake.addColorStop(0,"#A9CCE3"); lake.addColorStop(1,"#5D6D7E");
    ctx.fillStyle = lake; ctx.fillRect(0,310,640,130);
    ctx.fillStyle = "rgba(31,41,55,.03)";
    for (let i=0;i<450;i++) ctx.fillRect((i*73)%640,(i*131)%440,2,2);
  } else {
    const bg = ctx.createLinearGradient(0,0,640,440);
    bg.addColorStop(0,"#E0E7FF"); bg.addColorStop(.5,"#FCE7F3"); bg.addColorStop(1,"#DBEAFE");
    ctx.fillStyle = bg; ctx.fillRect(0,0,640,440);
    ctx.fillStyle = "#6366F1";
    ctx.beginPath(); ctx.ellipse(320,405,130,95,0,Math.PI,Math.PI*2); ctx.fill();
    ctx.fillStyle = "#F5CBA7"; ctx.fillRect(295,260,50,55);
    ctx.beginPath(); ctx.ellipse(320,195,68,82,0,0,Math.PI*2); ctx.fill();
    ctx.strokeStyle = "rgba(255,255,255,.85)"; ctx.lineWidth=4;
    ctx.beginPath(); ctx.arc(320,195,108,0,Math.PI*2); ctx.stroke();
  }
  ctx.save();
  const label = type === "ai" ? "AI Portrait Sample" : "Natural Photo Sample";
  ctx.font = "600 14px Inter, sans-serif";
  const width = ctx.measureText(label).width + 28;
  ctx.fillStyle = type === "ai" ? "#FEF2F2" : "#ECFDF5";
  ctx.beginPath(); ctx.roundRect(18,18,width,34,10); ctx.fill();
  ctx.fillStyle = type === "ai" ? "#DC2626" : "#059669";
  ctx.fillText(label,32,40); ctx.restore();
  return canvas.toDataURL("image/png");
}
