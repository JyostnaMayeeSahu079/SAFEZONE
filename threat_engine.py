"""
SAFEZONE Threat Detection & Analysis Engine
Provides multi-vector scam, phishing, malicious URL, SMS/chat, QR code and payment fraud detection.
"""

import re
import math
import urllib.parse
from datetime import datetime
import numpy as np

# Legitimate trusted domains for brand comparison
LEGITIMATE_BRANDS = {
    "google": ["google.com", "google.co.in", "youtube.com", "gmail.com"],
    "microsoft": ["microsoft.com", "live.com", "outlook.com", "office.com"],
    "apple": ["apple.com", "icloud.com"],
    "amazon": ["amazon.com", "amazon.in", "primevideo.com"],
    "netflix": ["netflix.com"],
    "paypal": ["paypal.com", "paypal.me"],
    "facebook": ["facebook.com", "fb.com", "meta.com"],
    "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com"],
    "telegram": ["telegram.org", "t.me"],
    "sbi": ["onlinesbi.sbi", "sbi.co.in"],
    "hdfc": ["hdfcbank.com"],
    "icici": ["icicibank.com"],
    "axis": ["axisbank.com"],
    "paytm": ["paytm.com"],
    "phonepe": ["phonepe.com"],
    "bhim": ["bhimupi.org.in"],
    "fedex": ["fedex.com"],
    "dhl": ["dhl.com"],
    "indiapost": ["indiapost.gov.in"],
    "incometax": ["incometax.gov.in"],
    "uidai": ["uidai.gov.in"],
}

# Suspicious TLDs frequently abused in phishing campaigns
SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".click", ".work", ".loan", ".zip", ".review",
    ".tk", ".ml", ".ga", ".cf", ".gq", ".buzz", ".rest", ".cc",
    ".kim", ".fit", ".monster", ".icu", ".cam", ".vip", ".country"
}

# Known URL shorteners (obscure destination)
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "is.gd", "t.co", "cutt.ly", "ow.ly",
    "rb.gy", "shorturl.at", "bl.ink", "tiny.cc", "soo.gd"
}

# Suspicious keywords in URLs
URL_SUSPICIOUS_KEYWORDS = [
    ("verify-account", 25, "Urgent account verification bait"),
    ("account-suspended", 25, "Fake suspension notice"),
    ("account-locked", 25, "Fake account lockout warning"),
    ("confirm-identity", 20, "Identity confirmation harvesting"),
    ("urgent-action", 20, "High urgency manipulation"),
    ("free-money", 30, "Unrealistic financial promise"),
    ("claim-prize", 30, "Fake prize claim bait"),
    ("lottery", 25, "Lottery scam indicator"),
    ("winner", 20, "Fake sweepstakes winner notice"),
    ("password-reset", 15, "Potential credential reset phishing"),
    ("otp-verify", 25, "Potential OTP theft page"),
    ("kyc-update", 30, "Fake banking KYC update trap"),
    ("pan-update", 25, "Fake PAN card update phishing"),
    ("refund-claim", 25, "Fake tax/refund processing bait"),
    ("apk-download", 20, "Potentially malicious app sideloading"),
    ("digital-arrest", 35, "Digital arrest extortion scam"),
    ("electricity-bill", 25, "Fake utility bill disconnection scam"),
    ("customs-clearance", 25, "Fake parcel customs fee bait"),
]

# Character substitution map for typosquatting detection
LEET_MAP = {
    '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't',
    '8': 'b', '@': 'a', '$': 's', 'vv': 'w', 'rn': 'm'
}

def clean_domain_string(s):
    res = s.lower()
    for char, rep in LEET_MAP.items():
        res = res.replace(char, rep)
    return res

def levenshtein_distance(s1, s2):
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]

def analyze_url(url_string):
    """
    Comprehensive multi-point URL security inspection.
    Returns: dict with risk_score (0-100), risk_level, findings, recommendations, details.
    """
    if not url_string or not isinstance(url_string, str):
        return {
            "error": "Invalid input. Please provide a URL string.",
            "risk_score": 0,
            "risk_level": "UNKNOWN"
        }

    raw_url = url_string.strip()
    if not re.match(r'^https?://', raw_url, re.IGNORECASE):
        test_url = "https://" + raw_url
    else:
        test_url = raw_url

    try:
        parsed = urllib.parse.urlparse(test_url)
    except Exception:
        return {
            "error": "Could not parse URL structure.",
            "risk_score": 90,
            "risk_level": "HIGH",
            "findings": ["Malformed or corrupt URL structure."]
        }

    hostname = (parsed.hostname or "").lower()
    full_path = (parsed.path + ("?" + parsed.query if parsed.query else "")).lower()
    full_url_lower = test_url.lower()

    if not hostname or ("." not in hostname and hostname != "localhost"):
        return {
            "error": "Invalid domain name in URL.",
            "risk_score": 60,
            "risk_level": "MEDIUM",
            "findings": ["URL does not contain a valid top-level domain."]
        }

    risk_score = 0
    findings = []
    category_tags = []
    security_indicators = {}

    # 1. Protocol check
    if parsed.scheme.lower() == "http":
        risk_score += 20
        findings.append({
            "severity": "medium",
            "title": "Insecure Connection (HTTP)",
            "desc": "The website uses unencrypted HTTP instead of secure HTTPS. Data sent to this site can be intercepted."
        })
        security_indicators["ssl"] = "Insecure (HTTP)"
    else:
        security_indicators["ssl"] = "Secure (HTTPS)"

    # 2. IP Address Hostname
    ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
    if re.match(ip_pattern, hostname):
        risk_score += 40
        category_tags.append("IP-Hosted Host")
        findings.append({
            "severity": "high",
            "title": "Direct IP Hostname Used",
            "desc": f"The website links directly to a raw numerical IP address ({hostname}) rather than a registered domain name. This is a common tactic of temporary phishing servers."
        })
        security_indicators["host_type"] = "Raw IP Address"
    else:
        security_indicators["host_type"] = "Domain Name"

    # 3. URL Shortener detection
    for shortener in URL_SHORTENERS:
        if hostname == shortener or hostname.endswith("." + shortener):
            risk_score += 20
            category_tags.append("Shortened Link")
            findings.append({
                "severity": "medium",
                "title": "URL Shortener Detected",
                "desc": f"Uses '{shortener}' to hide the true destination website. Scammers use link shorteners to bypass automated scam filters."
            })
            security_indicators["shortener"] = True
            break

    # 4. Suspicious TLD check
    for tld in SUSPICIOUS_TLDS:
        if hostname.endswith(tld):
            risk_score += 25
            category_tags.append("Suspicious TLD")
            findings.append({
                "severity": "medium",
                "title": f"High-Risk TLD Extension ({tld})",
                "desc": f"The '{tld}' top-level domain is frequently associated with disposable cybercrime and spam domains."
            })
            break

    # 5. Brand Impersonation / Typosquatting Detection
    clean_host = clean_domain_string(hostname)
    impersonated_brand = None

    for brand, legit_domains in LEGITIMATE_BRANDS.items():
        is_legit = any(hostname == ld or hostname.endswith("." + ld) for ld in legit_domains)
        if is_legit:
            continue
        
        # Check if brand name appears in hostname
        if brand in hostname or brand in clean_host:
            impersonated_brand = brand
            risk_score += 50
            category_tags.append("Brand Spoofing")
            findings.append({
                "severity": "critical",
                "title": f"Potential Brand Impersonation: '{brand.upper()}'",
                "desc": f"The domain '{hostname}' appears to impersonate {brand.upper()}, but is NOT on their legitimate domain list ({', '.join(legit_domains[:2])})."
            })
            break
        
        # Check Levenshtein distance for domain root
        domain_parts = hostname.split('.')
        if len(domain_parts) >= 2:
            main_domain = domain_parts[-2]
            if len(main_domain) >= 4 and len(brand) >= 4:
                dist = levenshtein_distance(main_domain, brand)
                if dist == 1:
                    impersonated_brand = brand
                    risk_score += 45
                    category_tags.append("Typosquatting")
                    findings.append({
                        "severity": "critical",
                        "title": f"Lookalike Typosquatting Detected",
                        "desc": f"The domain label '{main_domain}' is 1 character away from legitimate brand '{brand}'. This is typical phishing spoofing."
                    })
                    break

    # 6. Suspicious Phishing Keywords
    matched_keywords = []
    for kw, points, label in URL_SUSPICIOUS_KEYWORDS:
        if kw in full_url_lower:
            matched_keywords.append(kw)
            risk_score += points
            findings.append({
                "severity": "high" if points >= 25 else "medium",
                "title": f"Phishing Keyword Found: '{kw}'",
                "desc": f"{label}. Legitimate institutions rarely format links with urgent warning tokens."
            })

    if matched_keywords:
        category_tags.append("Phishing Trigger")

    # 7. Multiple Subdomains check
    subdomain_parts = hostname.split(".")
    if len(subdomain_parts) > 3:
        risk_score += 15
        findings.append({
            "severity": "low",
            "title": "Excessive Subdomain Stacking",
            "desc": f"Domain contains {len(subdomain_parts)} parts ({hostname}). Phishers often stack subdomains like 'bank.login.verify.mysite.com' to deceive mobile users."
        })

    # 8. Unusually Long URL / Query Entropy
    if len(test_url) > 130:
        risk_score += 10
        findings.append({
            "severity": "low",
            "title": "Unusually Long URL",
            "desc": f"The URL is {len(test_url)} characters long. Attackers frequently embed base64 redirects and tracking tokens in long links."
        })

    # 9. Hyphens count in domain
    if hostname.count("-") >= 3:
        risk_score += 20
        findings.append({
            "severity": "medium",
            "title": "Multiple Hyphens in Domain Name",
            "desc": f"The domain has {hostname.count('-')} hyphens, a strong indicator of spoofed domain registrations."
        })

    # 10. Non-standard Web Ports
    if parsed.port and parsed.port not in [80, 443, 8080]:
        risk_score += 25
        findings.append({
            "severity": "medium",
            "title": f"Non-Standard Port ({parsed.port})",
            "desc": "The link directs traffic through a non-standard port, often used by malware control servers or clandestine phishing nodes."
        })

    # Cap risk score between 0 and 100
    risk_score = min(100, max(0, risk_score))

    # Determine risk level
    if risk_score >= 65:
        risk_level = "HIGH RISK"
        badge_class = "danger"
    elif risk_score >= 35:
        risk_level = "MEDIUM RISK"
        badge_class = "warning"
    else:
        risk_level = "LOW RISK"
        badge_class = "safe"

    if not findings:
        findings.append({
            "severity": "info",
            "title": "No Obvious Red Flags Detected",
            "desc": "The link does not exhibit typical typosquatting, blacklisted TLDs, or deceptive keyword patterns."
        })

    recommendations = []
    if risk_level == "HIGH RISK":
        recommendations.extend([
            "DO NOT open this link or click on buttons inside it.",
            "Never provide credentials, OTPs, ATM PINs, or banking passwords.",
            "If already opened, do not download any .apk or .exe files and immediately close your browser tab.",
            "Report this URL to cyber security authorities (e.g. cybercrime.gov.in / 1930)."
        ])
    elif risk_level == "MEDIUM RISK":
        recommendations.extend([
            "Verify the sender's identity through a trusted alternate channel (e.g., official phone number on back of your card).",
            "Avoid submitting sensitive personal data or financial info.",
            "Inspect the actual destination page address bar carefully before interacting."
        ])
    else:
        recommendations.extend([
            "While automated heuristics found no major flags, always practice standard caution.",
            "Verify that the SSL padlock is present and that certificates belong to the genuine organization.",
            "Remember that legitimate companies never ask for your account password or PIN via email or SMS."
        ])

    return {
        "input_url": raw_url,
        "clean_url": test_url,
        "hostname": hostname,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "badge_class": badge_class,
        "category_tags": category_tags or ["Standard URL"],
        "impersonated_brand": impersonated_brand,
        "findings": findings,
        "recommendations": recommendations,
        "security_indicators": security_indicators,
        "scanned_at": datetime.now().strftime("%b %d, %Y - %I:%M %p")
    }


def analyze_message(text_content):
    """
    Intelligent NLP scam and fraud message analyzer.
    Detects digital arrest, banking KYC, part-time job, lottery, sextortion, electricity bill, courier scams.
    """
    if not text_content or not isinstance(text_content, str):
        return {
            "error": "Invalid input. Please provide message text.",
            "risk_score": 0,
            "risk_level": "UNKNOWN"
        }

    raw_text = text_content.strip()
    text_lower = raw_text.lower()

    risk_score = 0
    scam_types = []
    findings = []
    extracted_entities = {
        "urls": [],
        "phones": [],
        "amounts": [],
        "urgent_words": []
    }

    # Extract URLs
    found_urls = re.findall(r'https?://[^\s]+|www\.[^\s]+|[a-zA-Z0-9-]+\.[a-zA-Z]{2,}(?:/[^\s]*)?', raw_text)
    # Filter plausible domain-like URLs
    cleaned_urls = []
    for u in found_urls:
        if '.' in u and not u.endswith('.') and len(u) > 4:
            cleaned_urls.append(u)
    extracted_entities["urls"] = list(set(cleaned_urls))[:5]

    # Extract Phone numbers
    found_phones = re.findall(r'(?:\+?\d{1,3}[-.\s]?)?\(?\d{3,5}\)?[-.\s]?\d{3,5}[-.\s]?\d{3,5}', raw_text)
    extracted_entities["phones"] = [p.strip() for p in found_phones if len(re.sub(r'\D', '', p)) >= 10][:4]

    # Extract Monetary Amounts
    found_amounts = re.findall(r'(?:₹|\$|€|£|rs\.?|inr|usd)\s*[\d,]+(?:\.\d+)?|[\d,]+\s*(?:lakh|crore|dollars|rupees)', raw_text, re.IGNORECASE)
    extracted_entities["amounts"] = list(set(found_amounts))[:4]

    # Scam Pattern Rule Sets
    SCAM_RULES = [
        {
            "name": "Digital Arrest / Police Extortion",
            "regex": r"(digital arrest|cbi officer|narcotics department|police warrant|customs seized|illegal parcel|skype interrogation|supreme court order|arrest warrant|money laundering case|ed officer)",
            "score": 55,
            "severity": "critical",
            "title": "Digital Arrest Extortion Pattern Detected",
            "desc": "Impersonates law enforcement (Police/CBI/ED/Customs) threatening imminent arrest or demanding money transfer for 'verification'. Indian Law Enforcement NEVER conducts arrests or takes statements over Skype/WhatsApp calls!"
        },
        {
            "name": "Bank Account Block / KYC Expiry",
            "regex": r"(account (?:will be )?block(?:ed)?|kyc (?:expired|update|suspended)|debit card (?:block|suspend)|pan card (?:link|update)|unauthorized transaction|immediate kyc|account suspended|reactivate your account)",
            "score": 45,
            "severity": "critical",
            "title": "Banking / KYC Suspension Trap",
            "desc": "Falsely claims your bank account, card, or PAN is blocked to induce panic. Banks NEVER send SMS asking to click external links for KYC."
        },
        {
            "name": "Lottery / Lucky Draw / Cash Prize",
            "regex": r"(congratulations you (?:have )?won|lottery|kbc lucky draw|cash prize of|claim (?:your )?reward|you are the lucky winner|spin and win|winner of ₹|prize claim code)",
            "score": 40,
            "severity": "high",
            "title": "Fake Lottery / Prize Lure",
            "desc": "Promises millions or luxury gifts for a contest you never entered, subsequently asking for 'processing fees' or banking details."
        },
        {
            "name": "Part-Time Job / Telegram Task Scam",
            "regex": r"(part[- ]time job|daily income|earn (?:₹|\$)[\d,]+|rate videos on youtube|google review task|hotel rating task|telegram manager|earn from home|daily salary|flexible working hours.*telegram)",
            "score": 45,
            "severity": "high",
            "title": "Work From Home / Task Scam",
            "desc": "Promises lucrative daily pay for simple tasks (like liking YouTube videos). Scammers pay small initial amounts, then demand large deposits for 'prepaid tasks' and lock your funds."
        },
        {
            "name": "Courier / Fake Delivery Failure",
            "regex": r"(parcel (?:could not|cannot) be delivered|fedex parcel|india post.*delivery|dhl.*parcel|address incomplete|update (?:your )?delivery address|pay (?:₹|\$)\d+ (?:delivery|customs) fee|reschedule delivery)",
            "score": 35,
            "severity": "high",
            "title": "Fake Delivery / Postal Courier Scam",
            "desc": "Pretends to be a postal courier claiming an address issue, tricking you into clicking a link and paying a small fee that steals your card details."
        },
        {
            "name": "Electricity / Utility Disconnection",
            "regex": r"(electricity (?:power )?will be disconnected|power cut at \d+|previous month bill not updated|contact electricity officer|bses|tneb|urgently contact \d{10})",
            "score": 45,
            "severity": "high",
            "title": "Electricity Bill Disconnection Threat",
            "desc": "Urgent SMS claiming power will be shut off tonight due to unpaid bills. Asks you to call a personal mobile number or download a remote-access app (AnyDesk/TeamViewer)."
        },
        {
            "name": "OTP / Credential Harvesting",
            "regex": r"(share (?:this )?otp|do not share.*otp.*with anyone|enter pin|your one time password is.*to claim|verify otp to receive|password reset code.*if not requested)",
            "score": 35,
            "severity": "high",
            "title": "OTP / Credential Solicitation",
            "desc": "Message attempts to elicit a One-Time Password or PIN. No legitimate company, bank, or support representative will ever ask for your OTP."
        },
        {
            "name": "Extortion / Sextortion Blackmail",
            "regex": r"(we have recorded (?:your )?webcam|video of you|send bitcoin|pay within 48 hours|compromised your device|trojan installed|reveal to your family)",
            "score": 50,
            "severity": "critical",
            "title": "Blackmail / Extortion Threat",
            "desc": "False claim of webcam recording or device hack designed to terrify you into sending cryptocurrency. These are automated spam blasts with zero evidence."
        },
        {
            "name": "High-Pressure Urgency Triggers",
            "regex": r"(within 24 hours|immediate action required|urgent attention|last warning|account will be permanently deleted|action required today|limited time offer)",
            "score": 20,
            "severity": "medium",
            "title": "Psychological Urgency Trigger",
            "desc": "Artificially imposes immediate deadlines to bypass your critical reasoning and provoke hasty action."
        }
    ]

    for rule in SCAM_RULES:
        if re.search(rule["regex"], text_lower):
            risk_score += rule["score"]
            scam_types.append(rule["name"])
            findings.append({
                "severity": rule["severity"],
                "title": rule["title"],
                "desc": rule["desc"]
            })

    # Additional score if suspicious URL + Urgency are combined
    if extracted_entities["urls"] and ("within 24 hours" in text_lower or "urgent" in text_lower or "immediate" in text_lower):
        risk_score += 15
        findings.append({
            "severity": "high",
            "title": "Dangerous Combination: Urgency + Embedded Link",
            "desc": "Combines psychological time panic with an external link, the classic recipe for phishing credential harvesting."
        })

    # Additional score if asking to call a random mobile number
    if extracted_entities["phones"] and ("officer" in text_lower or "manager" in text_lower or "support" in text_lower):
        risk_score += 15
        findings.append({
            "severity": "medium",
            "title": "Unofficial Contact Number Given",
            "desc": "Directs you to call an unofficial personal mobile number rather than a verified toll-free or official customer portal."
        })

    risk_score = min(100, max(0, risk_score))

    if risk_score >= 65:
        risk_level = "HIGH RISK"
        badge_class = "danger"
    elif risk_score >= 30:
        risk_level = "MEDIUM RISK"
        badge_class = "warning"
    else:
        risk_level = "LOW RISK"
        badge_class = "safe"

    if not findings:
        findings.append({
            "severity": "info",
            "title": "Low Scam Signal Content",
            "desc": "No standard phishing scripts, urgency triggers, or law enforcement impersonation patterns detected."
        })

    recommendations = []
    if risk_level == "HIGH RISK":
        recommendations.extend([
            "🛑 DO NOT reply, click any link, or dial any phone numbers in this message.",
            "Never share OTPs, passwords, UPI PINs, or bank account credentials.",
            "Block the sender immediately on SMS/WhatsApp/Telegram.",
            "If someone is threatening you with police arrest or legal action, note: Police NEVER call or video call citizens to demand money. Dial National Cyber Crime Helpline 1930."
        ])
    elif risk_level == "MEDIUM RISK":
        recommendations.extend([
            "Independently verify with the official service provider by visiting their genuine website directly.",
            "Do not rush: scammers rely on panic to bypass logical checks.",
            "Check if the message was sent from a personal 10-digit number pretending to be a bank (banks use official headers like VK-HDFCBK, AX-SBIIN)."
        ])
    else:
        recommendations.extend([
            "Exercise routine hygiene: never disclose sensitive credentials.",
            "Double-check sender details if the conversation later steers towards money transfers or OTPs."
        ])

    return {
        "input_text": raw_text[:300] + ("..." if len(raw_text) > 300 else ""),
        "risk_score": risk_score,
        "risk_level": risk_level,
        "badge_class": badge_class,
        "scam_categories": scam_types or ["General Message"],
        "findings": findings,
        "recommendations": recommendations,
        "extracted_entities": extracted_entities,
        "scanned_at": datetime.now().strftime("%b %d, %Y - %I:%M %p")
    }


def analyze_payment(payee_info, amount=0, questionnaire=None):
    """
    Evaluates UPI ID, payment details, and context questionnaire to identify payment fraud.
    """
    payee = (payee_info or "").strip()
    risk_score = 0
    findings = []
    category_tags = []

    # Check UPI handle format (e.g. user@okhdfcbank, merchant@upi)
    if payee and "@" in payee:
        vpa_user, vpa_handle = payee.split("@", 1)
        vpa_user_clean = vpa_user.lower()

        # Suspicious keywords in VPA user
        vpa_red_flags = [
            ("refund", 30, "Fake refund processing account"),
            ("cashback", 25, "Fake reward / cashback lure"),
            ("support", 25, "Fake tech support account"),
            ("helpline", 25, "Fake customer support impersonation"),
            ("customer", 20, "Generic customer service impersonator"),
            ("verify", 20, "Verification collection handle"),
            ("olx", 30, "Fake marketplace buyer/seller handle"),
            ("army", 30, "Army officer identity impersonation scam"),
            ("cbi", 40, "Law enforcement extortion handle"),
            ("kyc", 35, "Fake banking KYC charge handle")
        ]

        for word, pts, desc in vpa_red_flags:
            if word in vpa_user_clean:
                risk_score += pts
                category_tags.append(f"VPA Flag: {word}")
                findings.append({
                    "severity": "high",
                    "title": f"Suspicious Payee ID keyword: '{word}'",
                    "desc": f"{desc}. Real companies use formal merchant VPAs or registered gateways."
                })

        # Check if handle is solely numeric (e.g., random phone number)
        if vpa_user.isdigit() and len(vpa_user) >= 10:
            findings.append({
                "severity": "medium",
                "title": "Personal Individual Mobile VPA",
                "desc": f"This is an individual's personal UPI account, not a registered corporate or merchant account."
            })

    # Evaluate questionnaire answers if provided
    q = questionnaire or {}
    
    # 1. Was asked to scan QR to "receive" money
    if q.get("scan_qr_to_receive"):
        risk_score += 60
        category_tags.append("QR Receive Money Fraud")
        findings.append({
            "severity": "critical",
            "title": "CRITICAL: 'Scan QR to Receive Money' Fraud Attempt",
            "desc": "Scanning a QR code or entering your UPI PIN ALWAYS DEDUCTS money from your bank account! You NEVER need to enter your PIN or scan a QR code to receive payments."
        })

    # 2. Asked to enter UPI PIN to get reward/prize
    if q.get("enter_pin_for_reward"):
        risk_score += 60
        category_tags.append("PIN Entry Trap")
        findings.append({
            "severity": "critical",
            "title": "CRITICAL: Requested UPI PIN Entry",
            "desc": "Entering your UPI PIN authorizes a withdrawal. No bank or payment app ever asks you to enter your UPI PIN to claim money, refund, or prize."
        })

    # 3. Seller demands advance payment on OLX/Marketplace
    if q.get("advance_payment_unknown"):
        risk_score += 35
        category_tags.append("Advance Marketplace Fee")
        findings.append({
            "severity": "high",
            "title": "Advance Payment to Unverified Seller",
            "desc": "Common marketplace fraud: scammers ask for advance courier or booking deposit, then delete their account and vanish."
        })

    # 4. Pretending to be Military / CISF / Army personnel
    if q.get("claims_army_official"):
        risk_score += 40
        category_tags.append("Army / Official Impersonation")
        findings.append({
            "severity": "high",
            "title": "Army / CISF Official Impersonation",
            "desc": "Highly prevalent scam on classifieds where fraudster claims to be an Army soldier recently transferred, offering cheap vehicles or electronics."
        })

    # 5. Remote desktop app requested (AnyDesk, TeamViewer, RustDesk)
    if q.get("install_remote_app"):
        risk_score += 55
        category_tags.append("Remote Control Trojan")
        findings.append({
            "severity": "critical",
            "title": "CRITICAL: Asked to Install Screen-Sharing App",
            "desc": "The caller asked you to install AnyDesk, TeamViewer, or QuickSupport. This gives criminals total remote control of your phone to drain your bank accounts."
        })

    # 6. Unsolicited caller offering investment or stock returns
    if q.get("guaranteed_high_returns"):
        risk_score += 45
        category_tags.append("Ponzi / Fake Stock Scam")
        findings.append({
            "severity": "high",
            "title": "Fake Investment / Guaranteed Return Trap",
            "desc": "Unregulated trading groups on WhatsApp/Telegram lure victims with fake dashboard profits, then demand higher deposits to 'withdraw'."
        })

    risk_score = min(100, max(0, risk_score))

    if risk_score >= 65:
        risk_level = "HIGH RISK"
        badge_class = "danger"
    elif risk_score >= 30:
        risk_level = "MEDIUM RISK"
        badge_class = "warning"
    else:
        risk_level = "LOW RISK"
        badge_class = "safe"

    if not findings:
        findings.append({
            "severity": "info",
            "title": "No Obvious High-Risk Indicators in Checklist",
            "desc": "Always confirm the recipient name in your payment app before entering your PIN."
        })

    recommendations = []
    if risk_level == "HIGH RISK":
        recommendations.extend([
            "🛑 STOP! DO NOT PROCEED WITH THIS TRANSACTION.",
            "Remember: You NEVER enter your UPI PIN to receive money. PIN is only for sending money.",
            "If you installed AnyDesk or TeamViewer at the caller's request, uninstall it immediately and turn off Wi-Fi/Mobile Data.",
            "If money was already deducted, immediately call your bank's emergency debit block helpline and file a complaint at 1930 / cybercrime.gov.in within the golden hour."
        ])
    elif risk_level == "MEDIUM RISK":
        recommendations.extend([
            "Ask the seller/recipient to meet in person or use verified cash-on-delivery.",
            "Search the recipient's phone number and UPI ID online to see if others have reported them.",
            "Never pay advance token fees to strangers on classified ad portals."
        ])
    else:
        recommendations.extend([
            "Always verify that the recipient name displayed on your UPI app matches who you intended to pay.",
            "Keep daily UPI transaction limits set to reasonable amounts to mitigate exposure."
        ])

    return {
        "payee": payee or "Not provided",
        "amount": amount,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "badge_class": badge_class,
        "category_tags": category_tags or ["Standard Payment"],
        "findings": findings,
        "recommendations": recommendations,
        "scanned_at": datetime.now().strftime("%b %d, %Y - %I:%M %p")
    }


def decode_qr_image(image_bytes):
    """
    Decodes QR code from raw image bytes using OpenCV cv2.QRCodeDetector.
    Returns decoded data and analysis.
    """
    import cv2

    nparr = np.frombuffer(image_bytes, np.uint8)
    img = cv2.imdecode(nparr, cv2.IMREAD_COLOR)

    if img is None:
        return {
            "success": False,
            "error": "Could not read image format. Please upload a valid PNG, JPG, or WEBP image."
        }

    detector = cv2.QRCodeDetector()
    decoded_text, points, _ = detector.detectAndDecode(img)

    if not decoded_text:
        # Try resizing / enhancing contrast if initial detection fails
        gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
        decoded_text, points, _ = detector.detectAndDecode(gray)

    if not decoded_text:
        return {
            "success": False,
            "qr_found": False,
            "message": "No QR code could be detected in this image. Ensure the QR code is clearly visible and well-lit."
        }

    # QR Code was found and decoded!
    qr_data = decoded_text.strip()
    analysis = {}

    # Check if UPI payment string: upi://pay?...
    if qr_data.startswith("upi://pay"):
        parsed_upi = urllib.parse.urlparse(qr_data)
        params = urllib.parse.parse_qs(parsed_upi.query)
        
        payee_vpa = params.get("pa", [""])[0]
        payee_name = params.get("pn", [""])[0]
        amount = params.get("am", [""])[0]
        note = params.get("tn", [""])[0]

        payment_analysis = analyze_payment(payee_vpa, amount)
        
        # Add critical QR scam warning
        payment_analysis["findings"].insert(0, {
            "severity": "critical",
            "title": "⚠️ QR Payment Code Decoded",
            "desc": f"Scanning this QR will INITIATE PAYMENT to '{payee_name or payee_vpa}'. If someone sent you this saying 'Scan this QR to receive your money or refund', IT IS 100% A FRAUD TRICK!"
        })
        payment_analysis["risk_score"] = max(payment_analysis["risk_score"], 60)
        payment_analysis["risk_level"] = "HIGH RISK" if payment_analysis["risk_score"] >= 65 else "MEDIUM RISK"

        analysis = {
            "type": "UPI Payment QR Code",
            "payee_vpa": payee_vpa,
            "payee_name": payee_name,
            "amount": amount,
            "note": note,
            "payment_analysis": payment_analysis
        }

    elif qr_data.startswith("http://") or qr_data.startswith("https://"):
        url_analysis = analyze_url(qr_data)
        analysis = {
            "type": "Website Link QR Code",
            "url": qr_data,
            "url_analysis": url_analysis
        }

    else:
        text_analysis = analyze_message(qr_data)
        analysis = {
            "type": "Plain Text / Data QR Code",
            "content": qr_data,
            "text_analysis": text_analysis
        }

    return {
        "success": True,
        "qr_found": True,
        "raw_payload": qr_data,
        "analysis": analysis
    }


def get_trending_threats():
    """
    Returns curated active threat intelligence alerts for user awareness.
    """
    return [
        {
            "id": "th-01",
            "title": "Digital Arrest Extortion Racket",
            "category": "Extortion Scam",
            "severity": "Critical",
            "badge": "danger",
            "summary": "Fraudsters pose as CBI / Police officers in uniform over Skype or WhatsApp video calls, claiming a courier parcel in your name contained narcotics and fake passports.",
            "red_flags": [
                "Demands Skype video call from a fake police station background",
                "Issues forged arrest warrant with Supreme Court / CBI seals",
                "Orders you not to inform family or disconnect the call",
                "Demands money transfer to 'reserve account' for fund verification"
            ],
            "action": "Disconnect immediately. Genuine police NEVER interrogate or arrest via video calls. Dial 1930 immediately."
        },
        {
            "id": "th-02",
            "title": "Electricity Bill Power Disconnection SMS",
            "category": "Utility Fraud",
            "severity": "High",
            "badge": "warning",
            "summary": "Victims receive SMS: 'Your electricity power will be disconnected tonight at 9:30 PM due to unpaid bill. Call officer at 98xxxxxx.'",
            "red_flags": [
                "Sent from ordinary 10-digit personal mobile number",
                "Creates high panic of power cutoff in a few hours",
                "Instructs you to download AnyDesk/TeamViewer to update bill"
            ],
            "action": "Never call numbers in such SMS. Check your electricity bill status on your electricity board's official app or portal."
        },
        {
            "id": "th-03",
            "title": "Part-Time YouTube / Telegram Task Scam",
            "category": "Employment Fraud",
            "severity": "High",
            "badge": "warning",
            "summary": "Unsolicited WhatsApp job offers: 'Earn ₹3,000 - ₹5,000 per day by giving 5-star ratings to hotels and YouTube videos.'",
            "red_flags": [
                "First 2 tasks pay ₹150 to build trust",
                "Later invited into VIP Telegram groups",
                "Demanded to deposit ₹5,000 to ₹50,000 to unlock 'prepaid task payouts'",
                "Withdrawals are blocked forever with demands for more tax"
            ],
            "action": "No legitimate employer asks candidates to pay money to receive salary or unlock tasks. Block and report."
        },
        {
            "id": "th-04",
            "title": "Scan QR Code to Receive Money / Refund Scam",
            "category": "UPI Payment Fraud",
            "severity": "Critical",
            "badge": "danger",
            "summary": "Scammer poses as OLX buyer or customer care and sends a QR code claiming 'Scan this QR code and your ₹10,000 refund will be credited.'",
            "red_flags": [
                "Claims scanning QR code will 'credit' money to your account",
                "Asks you to enter your UPI PIN to receive money"
            ],
            "action": "Golden Rule of UPI: Entering your UPI PIN or scanning a QR code is ONLY for SENDING money, NEVER for receiving it."
        },
        {
            "id": "th-05",
            "title": "Fake India Post / FedEx Parcel Rescheduling SMS",
            "category": "Phishing Link",
            "severity": "Medium",
            "badge": "warning",
            "summary": "SMS says your package has arrived at terminal but cannot be delivered due to incomplete street address. Prompts to update address on lookalike link.",
            "red_flags": [
                "Link uses domain like `indiapost-update.top` or `fedex-redelivery.xyz`",
                "Demands a small ₹25 or $0.50 re-delivery payment to capture full credit/debit card numbers"
            ],
            "action": "Track packages only on the official carrier app using your original tracking number."
        }
    ]


def get_quiz_scenarios():
    """
    Returns gamified Cyber Defense IQ interactive test scenarios.
    """
    return [
        {
            "id": 1,
            "title": "The Urgent Bank SMS",
            "sender": "+91-98452-11029",
            "message": "Dear SBI Customer, your YONO account has been suspended today due to missing PAN card. Click here immediately to update PAN and resume services: http://sbi-yono-kyc.top/update",
            "context": "Received on SMS during banking hours.",
            "is_scam": True,
            "scam_type": "Banking Phishing & KYC Trap",
            "explanation": "State Bank of India (SBI) will NEVER send an SMS from a personal 10-digit mobile number, nor use non-official domains like '.top'. Legitimate SBI SMS comes from official sender IDs like 'SBIBNK' or 'SBISMS'.",
            "options": [
                {"id": "a", "text": "Click the link and quickly submit PAN details to avoid suspension", "is_correct": False},
                {"id": "b", "text": "Ignore the link, delete SMS, and verify account on official SBI YONO app", "is_correct": True},
                {"id": "c", "text": "Call the sender mobile number to ask why it's suspended", "is_correct": False}
            ]
        },
        {
            "id": 2,
            "title": "The OLX Buyer with a QR Code",
            "sender": "Buyer on OLX Chat",
            "message": "Hello, I want to buy your sofa for ₹12,000. I am sending you a QR code on WhatsApp. Please scan it in PhonePe and enter your UPI PIN so the ₹12,000 will be credited directly to your bank account.",
            "context": "You just listed furniture for sale on OLX.",
            "is_scam": True,
            "scam_type": "UPI QR Code Reverse Fraud",
            "explanation": "You NEVER enter your UPI PIN or scan a QR code to receive money! Entering your PIN always deducts money from your bank account.",
            "options": [
                {"id": "a", "text": "Scan the QR code and enter PIN to accept the ₹12,000 payment", "is_correct": False},
                {"id": "b", "text": "Refuse to scan QR; insist on direct bank transfer or cash upon pickup", "is_correct": True},
                {"id": "c", "text": "Send him your debit card details instead", "is_correct": False}
            ]
        },
        {
            "id": 3,
            "title": "The Dream Job Offer",
            "sender": "HR Manager via Telegram",
            "message": "Hi! We found your profile on LinkedIn. We offer part-time tasks: like 3 YouTube videos and earn ₹500 immediately. You only need to pay a ₹1,000 security deposit to activate your VIP task wallet.",
            "context": "Unsolicited message on Telegram.",
            "is_scam": True,
            "scam_type": "Prepaid Task / Work From Home Scam",
            "explanation": "Real employers never recruit for YouTube rating jobs over Telegram, and legitimate companies never charge candidates any 'activation fee' or 'deposit' to work.",
            "options": [
                {"id": "a", "text": "Pay the ₹1,000 deposit because earning ₹500 per task will quickly recover it", "is_correct": False},
                {"id": "b", "text": "Block the Telegram account immediately and report as spam", "is_correct": True},
                {"id": "c", "text": "Share your Aadhaar card for official employment paperwork", "is_correct": False}
            ]
        },
        {
            "id": 4,
            "title": "The CBI Skype Call",
            "sender": "Call from 'Police Headquarters'",
            "message": "This is Inspector Sharma from Cyber Cell. A courier package containing 5 fake passports and 100g MDMA drug was intercepted at Mumbai Airport in your name. You are under Digital Arrest. You must stay on Skype video call and transfer your bank balance to the government clearance vault for verification.",
            "context": "Incoming video call from a person wearing a police uniform.",
            "is_scam": True,
            "scam_type": "Digital Arrest Extortion Fraud",
            "explanation": "The term 'Digital Arrest' does not exist under Indian or international law. Real police never conduct interrogations via Skype/WhatsApp or demand money transfer to 'clearance vaults'.",
            "options": [
                {"id": "a", "text": "Follow their instructions and transfer money to prove your innocence", "is_correct": False},
                {"id": "b", "text": "Hang up immediately, do not pay anything, and report to Cyber Crime Helpline 1930", "is_correct": True},
                {"id": "c", "text": "Beg them not to arrest you and negotiate a smaller payment", "is_correct": False}
            ]
        }
    ]
