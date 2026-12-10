/**
 * Internship Scam Shield - Rule-Based Red Flag Detector
 * Evaluates internship/job offer text and classifies it as Safe, Suspicious, or Fake.
 */

const FREE_EMAIL_DOMAINS = new Set([
  "gmail.com",
  "yahoo.com",
  "yahoo.in",
  "yahoo.co.in",
  "outlook.com",
  "hotmail.com",
  "live.com",
  "icloud.com",
  "protonmail.com",
  "proton.me",
  "rediffmail.com",
  "aol.com",
  "mail.com",
  "yandex.com"
]);

function collectMatches(text, patterns) {
  const matches = [];
  for (const regex of patterns) {
    const flags = regex.flags.includes("g") ? regex.flags : `${regex.flags}g`;
    const globalRegex = new RegExp(regex.source, flags);
    let match;
    while ((match = globalRegex.exec(text)) !== null) {
      const value = match[0].trim();
      if (value && !matches.some((m) => m.toLowerCase() === value.toLowerCase())) {
        matches.push(value);
      }
      if (match.index === globalRegex.lastIndex) {
        globalRegex.lastIndex++;
      }
    }
  }
  return matches.slice(0, 4);
}

function checkAskingForMoney(text) {
  // Ignore explicit negations like "no registration fee" or "zero fee".
  const sanitized = text.replace(
    /\b(?:no|zero|without|never|not|free\s+of)\s+(?:any\s+)?(?:registration|training|security|processing|joining|onboarding|application|hidden|upfront)?\s*(?:fees?|charges?|deposits?|costs?|money|payment)\b/gi,
    " "
  );

  const patterns = [
    /\b(?:registration|security|training|processing|onboarding|enrollment|certificate|kit|laptop|id\s*card|verification|refundable)\s*(?:fee|fees|charge|charges|deposit|amount|payment)\b/i,
    /\b(?:pay|send|transfer|deposit)\s+(?:rs\.?|inr|₹|\$)?\s*\d[\d,]*(?:\s*(?:only|rs|inr|usd))?/i,
    /(?:rs\.?|inr|₹|\$)\s*\d[\d,]*\s*(?:registration|security|training|refundable|fee|deposit|charge)/i,
    /\b(?:upi|paytm|gpay|google\s*pay|phonepe|bank\s*transfer|crypto|usdt)\b.{0,40}\b(?:pay|send|transfer|fee|deposit|confirm)\b/i,
    /\b(?:pay|send|transfer)\b.{0,40}\b(?:upi|paytm|gpay|google\s*pay|phonepe|qr\s*code)\b/i
  ];

  const matches = collectMatches(sanitized, patterns);
  if (matches.length > 0) {
    return {
      id: "money",
      label: "Asking for Money / Fees",
      triggered: true,
      severity: "critical",
      points: 55,
      matches,
      explanation:
        "Legitimate internships pay you — they never ask students for registration fees, security deposits, or paid training kits."
    };
  }

  return {
    id: "money",
    label: "Asking for Money / Fees",
    triggered: false,
    severity: "none",
    points: 0,
    matches: [],
    explanation: "No upfront fees or payment requests detected."
  };
}

function checkInformalMessaging(text) {
  const patterns = [
    /\b(?:telegram|t\.me\/|telegram\s*(?:id|channel|group|handle|link)|@[a-z0-9_]{4,}(?=.*telegram))\b/i,
    /\b(?:whatsapp|wa\.me\/|ping\s*(?:me\s*)?on\s*whatsapp|message\s*(?:us\s*)?on\s*whatsapp|whatsapp\s*(?:number|group|only))\b/i,
    /\b(?:dm\s*(?:us|me)\s*on\s*(?:instagram|telegram|whatsapp|snapchat)|signal\s*app)\b/i
  ];

  const matches = collectMatches(text, patterns);
  if (matches.length > 0) {
    return {
      id: "messaging",
      label: "Telegram / WhatsApp Recruiting",
      triggered: true,
      severity: "high",
      points: 25,
      matches,
      explanation:
        "Scammers move conversations to Telegram or WhatsApp so there is no verifiable company email trail."
    };
  }

  return {
    id: "messaging",
    label: "Telegram / WhatsApp Recruiting",
    triggered: false,
    severity: "none",
    points: 0,
    matches: [],
    explanation: "No Telegram or WhatsApp-only communication push detected."
  };
}

function checkOfficialEmail(text) {
  const emailRegex = /[a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/g;
  const emails = [];
  const freeEmails = [];
  const officialEmails = [];

  let match;
  while ((match = emailRegex.exec(text)) !== null) {
    const full = match[0].toLowerCase();
    const domain = match[1].toLowerCase();
    if (!emails.includes(full)) {
      emails.push(full);
      if (FREE_EMAIL_DOMAINS.has(domain)) {
        freeEmails.push(full);
      } else {
        officialEmails.push(full);
      }
    }
  }

  if (freeEmails.length > 0 && officialEmails.length === 0) {
    return {
      id: "email",
      label: "No Official Company Email",
      triggered: true,
      severity: "high",
      points: 24,
      matches: freeEmails.slice(0, 3),
      explanation:
        "The offer uses a free personal webmail address (like Gmail/Yahoo) instead of an official company domain email."
    };
  }

  const hasOfficialWebsite = /\bhttps?:\/\/(?!(?:t\.me|wa\.me|bit\.ly|tinyurl\.com|forms\.gle))[a-z0-9.-]+\.[a-z]{2,}/i.test(
    text
  );

  if (emails.length === 0 && !hasOfficialWebsite) {
    return {
      id: "email",
      label: "No Official Company Email",
      triggered: true,
      severity: "medium",
      points: 15,
      matches: ["No company email or official domain URL found"],
      explanation:
        "There is no official company email address or verifiable corporate portal mentioned in the message."
    };
  }

  return {
    id: "email",
    label: "Official Email / Domain",
    triggered: false,
    severity: "none",
    points: 0,
    matches: officialEmails.slice(0, 3),
    explanation:
      officialEmails.length > 0
        ? `Includes a company domain email (${officialEmails[0]}). Verify the domain matches the real company.`
        : "Includes an external web link (still verify the domain is authentic)."
  };
}

function parseNumericAmount(rawNumber, multiplierToken) {
  let num = Number(String(rawNumber).replace(/,/g, ""));
  if (Number.isNaN(num)) return 0;
  const mult = (multiplierToken || "").toLowerCase();
  if (mult === "k") num *= 1000;
  if (mult === "l" || mult === "lac" || mult === "lakh" || mult === "lakhs") num *= 100000;
  return num;
}

function checkTooHighSalary(text) {
  const matches = [];
  let maxScore = 0;

  // Check explicit unrealistic claims in text.
  const hypePatterns = [
    /\b(?:earn|make|get)\s+(?:up\s*to\s*)?(?:lakhs?|₹\s*\d[\d,]*\s*(?:per\s*day|\/\s*day|daily|per\s*week|\/\s*week|weekly))\b/i,
    /\b(?:unlimited\s+earning|guaranteed\s+income|easy\s+money|1\s*(?:to\s*2\s*)?hours?\s*(?:a|per)\s*day.*(?:₹|rs\.?|inr|\$)\s*\d+)/i,
    /\b(?:₹|rs\.?|inr)\s*\d[\d,]*\s*(?:k|lakh|lakhs)?\s*(?:\/|\s*per\s*)\s*(?:day|week)\b/i
  ];

  const hypeMatches = collectMatches(text, hypePatterns);
  if (hypeMatches.length > 0) {
    matches.push(...hypeMatches);
    maxScore = Math.max(maxScore, 28);
  }

  // Check monthly INR stipends above typical internship ranges (>= ₹45,000/month).
  const inrRegex =
    /(?:₹|rs\.?|inr)\s*(\d[\d,]*(?:\.\d+)?)\s*(k|lakh|lakhs|lac)?(?:\s*(?:-|to)\s*(?:₹|rs\.?|inr)?\s*(\d[\d,]*(?:\.\d+)?)\s*(k|lakh|lakhs|lac)?)?\s*(?:\/|\s*per\s*)?\s*(month|mo|mth|week|wk|day)?/gi;

  let m;
  while ((m = inrRegex.exec(text)) !== null) {
    // Skip if context clearly refers to a fee/deposit rather than pay/stipend.
    const windowStart = Math.max(0, m.index - 25);
    const windowEnd = Math.min(text.length, m.index + m[0].length + 25);
    const context = text.slice(windowStart, windowEnd);
    if (/\b(?:fee|deposit|charge|pay\s+₹|pay\s+rs)\b/i.test(context)) continue;

    const val1 = parseNumericAmount(m[1], m[2]);
    const val2 = m[3] ? parseNumericAmount(m[3], m[4] || m[2]) : val1;
    const highVal = Math.max(val1, val2);
    const period = (m[5] || "month").toLowerCase();

    const isDailyHigh = period.startsWith("day") && highVal >= 2000;
    const isWeeklyHigh = period.startsWith("w") && highVal >= 12000;
    const isMonthlyHigh = period.startsWith("m") && highVal >= 45000;

    if (isDailyHigh || isWeeklyHigh || isMonthlyHigh) {
      matches.push(m[0].trim());
      maxScore = Math.max(maxScore, highVal >= 75000 || isDailyHigh ? 28 : 22);
    }
  }

  // Check USD monthly stipends (>= $3,000/month or >= $150/day).
  const usdRegex =
    /\$\s*(\d[\d,]*(?:\.\d+)?)\s*(k)?\s*(?:\/|\s*per\s*)?\s*(month|mo|week|wk|day)?/gi;
  while ((m = usdRegex.exec(text)) !== null) {
    const val = parseNumericAmount(m[1], m[2]);
    const period = (m[3] || "month").toLowerCase();
    if (
      (period.startsWith("day") && val >= 150) ||
      (period.startsWith("w") && val >= 800) ||
      (period.startsWith("m") && val >= 3000)
    ) {
      matches.push(m[0].trim());
      maxScore = Math.max(maxScore, 24);
    }
  }

  const uniqueMatches = [...new Set(matches)].slice(0, 3);
  if (uniqueMatches.length > 0) {
    return {
      id: "salary",
      label: "Unrealistic Salary / Stipend",
      triggered: true,
      severity: "high",
      points: maxScore,
      matches: uniqueMatches,
      explanation:
        "Promises of unusually high stipends, daily payouts, or 'earn lakhs from home' are classic bait for student scams."
    };
  }

  return {
    id: "salary",
    label: "Unrealistic Salary / Stipend",
    triggered: false,
    severity: "none",
    points: 0,
    matches: [],
    explanation: "No unrealistic stipend or get-rich-quick compensation claims detected."
  };
}

function checkUrgentJoining(text) {
  const patterns = [
    /\b(?:urgent(?:ly)?\s+(?:joining|hiring|required|needed)|immediate\s+join(?:ing)?)\b/i,
    /\b(?:join\s+(?:today|immediately|within\s+\d+\s*(?:hours?|hrs?|minutes?))|apply\s+within\s+\d+\s*(?:hours?|hrs?))\b/i,
    /\b(?:limited\s+(?:seats?|slots?|openings?)\s*(?:left|available)?|slots?\s*(?:are\s*)?filling\s*fast|last\s*(?:chance|few\s*hours?|date\s+today))\b/i,
    /\b(?:offer\s+expires\s*(?:today|tonight|soon)|before\s+\d{1,2}\s*(?:am|pm)|hurry\s+up|act\s+fast)\b/i
  ];

  const matches = collectMatches(text, patterns);
  if (matches.length > 0) {
    return {
      id: "urgency",
      label: "Urgent Joining / Pressure Tactics",
      triggered: true,
      severity: "medium",
      points: 18,
      matches,
      explanation:
        "Artificial deadlines and pressure to join immediately are used to stop students from verifying the company."
    };
  }

  return {
    id: "urgency",
    label: "Urgent Joining / Pressure Tactics",
    triggered: false,
    severity: "none",
    points: 0,
    matches: [],
    explanation: "No high-pressure countdowns or forced immediate joining detected."
  };
}

function checkBonusRedFlags(text) {
  const extras = [];

  const noInterviewPatterns = [
    /\b(?:no\s+interview|without\s+(?:any\s+)?interview|direct\s+selection|pre-?selected|selected\s+without\s+interview|100%\s+(?:guaranteed|placement))\b/i
  ];
  const noInterviewMatches = collectMatches(text, noInterviewPatterns);
  if (noInterviewMatches.length > 0) {
    extras.push({
      id: "no_interview",
      label: "No Interview / Instant Selection",
      triggered: true,
      severity: "high",
      points: 22,
      matches: noInterviewMatches,
      explanation:
        "Real employers evaluate candidates through interviews or assessments before sending an offer."
    });
  }

  const sensitiveDocsPatterns = [
    /\b(?:aadhaar|aadhar|pan\s*card|bank\s*(?:account\s*)?details|passbook|cvv|otp|debit\s*card|credit\s*card)\b/i
  ];
  const docMatches = collectMatches(text, sensitiveDocsPatterns);
  if (docMatches.length > 0) {
    extras.push({
      id: "sensitive_docs",
      label: "Sensitive ID / Bank Details Requested",
      triggered: true,
      severity: "high",
      points: 25,
      matches: docMatches,
      explanation:
        "Never share Aadhaar, PAN, OTPs, or bank account credentials before verifying a legitimate offer."
    });
  }

  return extras;
}

function detectGreenFlags(text, checks) {
  const greenFlags = [];

  if (/\b(?:no|zero|without)\s+(?:any\s+)?(?:registration|hidden|joining)?\s*(?:fees?|charges?|deposits?)\b/i.test(text)) {
    greenFlags.push("Explicitly states there are no fees or deposits.");
  }

  if (/\b(?:technical\s+interview|interview\s+(?:round|process|schedule)|coding\s+(?:test|assessment)|assignment\s+round|hr\s+round)\b/i.test(text)) {
    greenFlags.push("Describes a structured interview or assessment process.");
  }

  const emailCheck = checks.find((c) => c.id === "email");
  if (emailCheck && !emailCheck.triggered && emailCheck.matches.length > 0) {
    greenFlags.push(`Uses a company domain email (${emailCheck.matches[0]}).`);
  }

  if (/\b(?:mentor(?:ship)?|offer\s+letter|duration\s*:\s*\d+|months?\s+internship|roles?\s+and\s+responsibilities)\b/i.test(text)) {
    greenFlags.push("Includes specific internship structure or role details.");
  }

  return greenFlags;
}

/**
 * Main analyzer entry point.
 * @param {string} rawText - Pasted internship or job offer text
 * @returns {object} Detailed verdict, risk score, checks, red flags, green flags, and advice
 */
export function analyzeOfferText(rawText) {
  const text = String(rawText || "").trim();
  if (text.length < 15) {
    throw new Error("Please paste at least a short paragraph of the job or internship offer (15+ characters).");
  }

  const coreChecks = [
    checkAskingForMoney(text),
    checkInformalMessaging(text),
    checkOfficialEmail(text),
    checkTooHighSalary(text),
    checkUrgentJoining(text)
  ];

  const bonusChecks = checkBonusRedFlags(text);
  const allChecks = [...coreChecks, ...bonusChecks];
  const redFlags = allChecks.filter((c) => c.triggered);
  const greenFlags = detectGreenFlags(text, coreChecks);

  const rawScore = redFlags.reduce((sum, item) => sum + item.points, 0);
  const riskScore = Math.min(100, rawScore);

  const askedForMoney = coreChecks[0].triggered;

  let verdict = "Safe";
  let summary =
    "No major scam indicators were found. Still verify the company's official website and LinkedIn before sharing personal details.";

  if (askedForMoney || riskScore >= 55) {
    verdict = "Fake";
    summary =
      "High scam risk! This offer shows strong fake-internship signals. Do not pay any fee, share IDs, or click unverified links.";
  } else if (riskScore >= 20 || redFlags.length >= 2) {
    verdict = "Suspicious";
    summary =
      "Proceed with caution. Several warning signs were detected that need independent verification before you reply or share documents.";
  }

  const adviceByVerdict = {
    Safe: [
      "Confirm the sender's domain matches the company's official website.",
      "Look up the company and recruiter on LinkedIn before your interview.",
      "Never pay any fee later in the onboarding process."
    ],
    Suspicious: [
      "Contact the company directly via the Careers email on their official website to confirm the offer.",
      "Refuse to move interviews solely to Telegram or personal WhatsApp.",
      "Do not share Aadhaar, PAN, or bank details until the company is verified."
    ],
    Fake: [
      "Do NOT pay any registration, training, laptop, or refundable fee.",
      "Block and report the sender on LinkedIn, WhatsApp, Telegram, or email.",
      "If you already sent money or bank info, contact your bank/cybercrime helpline (1930 in India) immediately."
    ]
  };

  return {
    verdict,
    riskScore,
    coreChecks,
    redFlags,
    greenFlags,
    summary,
    advice: adviceByVerdict[verdict],
    analyzedAt: new Date().toISOString()
  };
}

export const SAMPLE_OFFERS = {
  safe: `Subject: Interview Invitation — Frontend Engineering Intern at BrightWave Systems

Hello Student,
Thank you for applying to our 3-month Frontend Engineering Internship. We would like to invite you to Round 1 (a 45-minute technical interview and live coding discussion) this Thursday at 3:00 PM.

Role Details:
- Duration: 3 months (Hybrid)
- Stipend: ₹18,000/month
- Zero fees or deposits required at any stage.

Please confirm your availability by replying to careers@brightwavesystems.com or visiting https://brightwavesystems.com/careers.

Best regards,
Talent Acquisition Team, BrightWave Systems`,

  suspicious: `Hi! We saw your profile for a Digital Marketing Intern role at NovaGrowth Media.
Stipend: ₹18,000/month. Immediate joining required — limited seats left so confirm before 7 PM today!
Please send your resume to hr.novagrowth@gmail.com to book your slot.`,

  fake: `CONGRATULATIONS!! You are pre-selected WITHOUT INTERVIEW for Work-From-Home Data & Software Intern!
Stipend: ₹85,000/month (1 hour daily, guaranteed income).
Urgent joining today! Slots filling fast — pay ₹1,499 refundable registration & laptop security deposit via UPI before 5 PM and send screenshot on Telegram @hr_instantjoin. Also keep Aadhaar and PAN card ready.`
};
