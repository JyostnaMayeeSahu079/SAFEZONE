from flask import Flask, render_template, request, jsonify, redirect, url_for
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime
import json
import os
import threat_engine

app = Flask(__name__)

# Configure SQLite Database
base_dir = os.path.abspath(os.path.dirname(__file__))
app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{os.path.join(base_dir, 'safezone.db')}"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB max upload limit

db = SQLAlchemy(app)


class ScanHistory(db.Model):
    __tablename__ = "scan_history"

    id = db.Column(db.Integer, primary_key=True)
    scan_type = db.Column(db.String(50), nullable=False)  # 'Link Check', 'Message Check', 'Payment Check', 'Screenshot Check', 'QR Code Check'
    input_data = db.Column(db.Text, nullable=False)
    risk_score = db.Column(db.Integer, nullable=False)
    risk_level = db.Column(db.String(20), nullable=False)  # 'LOW RISK', 'MEDIUM RISK', 'HIGH RISK'
    threat_category = db.Column(db.String(100), default="General")
    findings_json = db.Column(db.Text, default="[]")
    recommendations_json = db.Column(db.Text, default="[]")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self):
        try:
            findings = json.loads(self.findings_json) if self.findings_json else []
        except Exception:
            findings = []
        try:
            recommendations = json.loads(self.recommendations_json) if self.recommendations_json else []
        except Exception:
            recommendations = []

        badge_class = "danger" if self.risk_level == "HIGH RISK" else ("warning" if self.risk_level == "MEDIUM RISK" else "safe")

        return {
            "id": self.id,
            "scan_type": self.scan_type,
            "input_data": self.input_data,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "badge_class": badge_class,
            "threat_category": self.threat_category,
            "findings": findings,
            "recommendations": recommendations,
            "created_at": self.created_at.strftime("%b %d, %Y - %I:%M %p"),
            "timestamp_iso": self.created_at.isoformat()
        }


# ==========================================
# PAGE ROUTES (Supporting both clean & .html URLs)
# ==========================================

@app.route("/")
@app.route("/index.html")
def home():
    return render_template("index.html")


@app.route("/check-link")
@app.route("/check-link.html")
def check_link_page():
    return render_template("check-link.html")


@app.route("/check-message")
@app.route("/check-message.html")
def check_message_page():
    return render_template("check-message.html")


@app.route("/before-pay")
@app.route("/before-pay.html")
def before_pay_page():
    return render_template("before-pay.html")


@app.route("/screenshot")
@app.route("/screenshot.html")
def screenshot_page():
    return render_template("screenshot.html")


@app.route("/history")
@app.route("/history.html")
def history_page():
    return render_template("history.html")


@app.route("/result")
@app.route("/result.html")
def result_page():
    return render_template("result.html")


@app.route("/threat-details")
@app.route("/threat-details.html")
def threat_details_page():
    return render_template("threat-details.html")


@app.route("/radar")
@app.route("/scam-radar.html")
def scam_radar_page():
    return render_template("scam-radar.html")


@app.route("/quiz")
@app.route("/scam-quiz.html")
def scam_quiz_page():
    return render_template("scam-quiz.html")


# ==========================================
# API SCAN ENDPOINTS
# ==========================================

@app.route("/api/scan/link", methods=["POST"])
def api_scan_link():
    data = request.get_json() or {}
    url_input = data.get("url", "").strip()

    if not url_input:
        return jsonify({"success": False, "error": "URL cannot be empty"}), 400

    analysis = threat_engine.analyze_url(url_input)

    # Save into DB
    try:
        new_scan = ScanHistory(
            scan_type="Link Check",
            input_data=analysis.get("input_url", url_input),
            risk_score=analysis.get("risk_score", 0),
            risk_level=analysis.get("risk_level", "LOW RISK"),
            threat_category=", ".join(analysis.get("category_tags", ["URL"])),
            findings_json=json.dumps(analysis.get("findings", [])),
            recommendations_json=json.dumps(analysis.get("recommendations", []))
        )
        db.session.add(new_scan)
        db.session.commit()
        analysis["scan_id"] = new_scan.id
    except Exception as e:
        db.session.rollback()
        analysis["scan_id"] = None
        print(f"Error saving scan: {e}")

    return jsonify({"success": True, "result": analysis})


@app.route("/api/scan/message", methods=["POST"])
def api_scan_message():
    data = request.get_json() or {}
    message_text = data.get("message", "").strip()

    if not message_text:
        return jsonify({"success": False, "error": "Message content cannot be empty"}), 400

    analysis = threat_engine.analyze_message(message_text)

    # Save into DB
    try:
        category = ", ".join(analysis.get("scam_categories", ["Message"]))
        new_scan = ScanHistory(
            scan_type="Message Check",
            input_data=analysis.get("input_text", message_text[:200]),
            risk_score=analysis.get("risk_score", 0),
            risk_level=analysis.get("risk_level", "LOW RISK"),
            threat_category=category,
            findings_json=json.dumps(analysis.get("findings", [])),
            recommendations_json=json.dumps(analysis.get("recommendations", []))
        )
        db.session.add(new_scan)
        db.session.commit()
        analysis["scan_id"] = new_scan.id
    except Exception as e:
        db.session.rollback()
        analysis["scan_id"] = None
        print(f"Error saving message scan: {e}")

    return jsonify({"success": True, "result": analysis})


@app.route("/api/scan/payment", methods=["POST"])
def api_scan_payment():
    data = request.get_json() or {}
    payee = data.get("payee", "").strip()
    amount = data.get("amount", 0)
    questionnaire = data.get("questionnaire", {})

    analysis = threat_engine.analyze_payment(payee, amount, questionnaire)

    # Save into DB
    try:
        display_input = f"To: {payee}" + (f" | ₹{amount}" if amount else "")
        new_scan = ScanHistory(
            scan_type="Payment Check",
            input_data=display_input,
            risk_score=analysis.get("risk_score", 0),
            risk_level=analysis.get("risk_level", "LOW RISK"),
            threat_category=", ".join(analysis.get("category_tags", ["Payment"])),
            findings_json=json.dumps(analysis.get("findings", [])),
            recommendations_json=json.dumps(analysis.get("recommendations", []))
        )
        db.session.add(new_scan)
        db.session.commit()
        analysis["scan_id"] = new_scan.id
    except Exception as e:
        db.session.rollback()
        analysis["scan_id"] = None
        print(f"Error saving payment scan: {e}")

    return jsonify({"success": True, "result": analysis})


@app.route("/api/scan/qr", methods=["POST"])
def api_scan_qr():
    if "file" not in request.files:
        return jsonify({"success": False, "error": "No image file uploaded"}), 400

    file = request.files["file"]
    if file.filename == "":
        return jsonify({"success": False, "error": "Empty file uploaded"}), 400

    try:
        image_bytes = file.read()
        qr_result = threat_engine.decode_qr_image(image_bytes)

        if not qr_result.get("qr_found"):
            return jsonify({
                "success": False,
                "qr_found": False,
                "message": qr_result.get("message", "No QR code detected.")
            })

        # Save to DB
        scan_id = None
        try:
            payload = qr_result.get("raw_payload", "")
            summary = qr_result.get("analysis", {})
            sub_analysis = summary.get("payment_analysis") or summary.get("url_analysis") or summary.get("text_analysis") or {}
            
            score = sub_analysis.get("risk_score", 40)
            level = sub_analysis.get("risk_level", "MEDIUM RISK")
            findings = sub_analysis.get("findings", [])
            recommendations = sub_analysis.get("recommendations", [])

            new_scan = ScanHistory(
                scan_type="QR Code Check",
                input_data=f"QR: {payload[:150]}",
                risk_score=score,
                risk_level=level,
                threat_category=summary.get("type", "QR Code"),
                findings_json=json.dumps(findings),
                recommendations_json=json.dumps(recommendations)
            )
            db.session.add(new_scan)
            db.session.commit()
            scan_id = new_scan.id
        except Exception as e:
            db.session.rollback()
            print(f"Error saving QR scan: {e}")

        qr_result["scan_id"] = scan_id
        return jsonify({"success": True, "result": qr_result})

    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/scan/screenshot", methods=["POST"])
def api_scan_screenshot():
    """
    Analyzes OCR-extracted text or uploaded screenshot content.
    """
    data = request.get_json() or {}
    extracted_text = data.get("text", "").strip()

    if not extracted_text:
        # Check if form data was posted
        extracted_text = request.form.get("text", "").strip()

    if not extracted_text:
        return jsonify({"success": False, "error": "No extracted text or analysis target provided."}), 400

    analysis = threat_engine.analyze_message(extracted_text)

    # Save to DB as Screenshot Check
    try:
        category = ", ".join(analysis.get("scam_categories", ["Screenshot OCR"]))
        new_scan = ScanHistory(
            scan_type="Screenshot Check",
            input_data=f"Image Text: {extracted_text[:180]}...",
            risk_score=analysis.get("risk_score", 0),
            risk_level=analysis.get("risk_level", "LOW RISK"),
            threat_category=category,
            findings_json=json.dumps(analysis.get("findings", [])),
            recommendations_json=json.dumps(analysis.get("recommendations", []))
        )
        db.session.add(new_scan)
        db.session.commit()
        analysis["scan_id"] = new_scan.id
    except Exception as e:
        db.session.rollback()
        analysis["scan_id"] = None
        print(f"Error saving screenshot scan: {e}")

    return jsonify({"success": True, "result": analysis})


# ==========================================
# HISTORY & STATS APIS
# ==========================================

@app.route("/api/stats")
def api_stats():
    total = ScanHistory.query.count()
    high_risk = ScanHistory.query.filter(ScanHistory.risk_level == "HIGH RISK").count()
    medium_risk = ScanHistory.query.filter(ScanHistory.risk_level == "MEDIUM RISK").count()
    low_risk = ScanHistory.query.filter(ScanHistory.risk_level == "LOW RISK").count()

    # Calculate average risk score
    all_scores = [s.risk_score for s in ScanHistory.query.all()]
    avg_score = round(sum(all_scores) / len(all_scores)) if all_scores else 42

    # Category distribution
    link_scans = ScanHistory.query.filter(ScanHistory.scan_type == "Link Check").count()
    msg_scans = ScanHistory.query.filter(ScanHistory.scan_type == "Message Check").count()
    pay_scans = ScanHistory.query.filter(ScanHistory.scan_type == "Payment Check").count()
    screen_scans = ScanHistory.query.filter(ScanHistory.scan_type.in_(["Screenshot Check", "QR Code Check"])).count()

    recent_scans = [
        s.to_dict() for s in ScanHistory.query.order_by(ScanHistory.created_at.desc()).limit(5).all()
    ]

    return jsonify({
        "success": True,
        "total_scans": total,
        "high_risk": high_risk,
        "medium_risk": medium_risk,
        "safe_checks": low_risk,
        "average_risk_score": avg_score,
        "distribution": {
            "link": link_scans,
            "message": msg_scans,
            "payment": pay_scans,
            "screenshot": screen_scans
        },
        "recent_scans": recent_scans
    })


@app.route("/api/history")
def api_history():
    scan_type = request.args.get("type")
    query = ScanHistory.query.order_by(ScanHistory.created_at.desc())

    if scan_type and scan_type != "all":
        query = query.filter(ScanHistory.scan_type == scan_type)

    limit = request.args.get("limit", 50, type=int)
    scans = [s.to_dict() for s in query.limit(limit).all()]

    return jsonify({"success": True, "scans": scans})


@app.route("/api/history/<int:scan_id>")
def api_get_single_history(scan_id):
    scan = ScanHistory.query.get(scan_id)
    if not scan:
        return jsonify({"success": False, "error": "Scan record not found"}), 404
    return jsonify({"success": True, "scan": scan.to_dict()})


@app.route("/api/history/<int:scan_id>", methods=["DELETE"])
def api_delete_history(scan_id):
    scan = ScanHistory.query.get(scan_id)
    if not scan:
        return jsonify({"success": False, "error": "Scan record not found"}), 404
    try:
        db.session.delete(scan)
        db.session.commit()
        return jsonify({"success": True, "message": "Record deleted"})
    except Exception as e:
        db.session.rollback()
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/history/clear", methods=["POST", "DELETE"])
def api_clear_history():
    try:
        ScanHistory.query.delete()
        db.session.commit()
        return jsonify({"success": True, "message": "All history cleared"})
    except Exception as e:
        db.session.rollback()
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/threat-intel")
def api_threat_intel():
    threats = threat_engine.get_trending_threats()
    return jsonify({"success": True, "threats": threats})


@app.route("/api/quiz")
def api_quiz():
    scenarios = threat_engine.get_quiz_scenarios()
    return jsonify({"success": True, "scenarios": scenarios})


@app.route("/api/health")
def health():
    return jsonify({
        "status": "success",
        "message": "SAFEZONE backend & Threat Engine are running",
        "timestamp": datetime.utcnow().isoformat()
    })


# ==========================================
# DATABASE SEEDING FOR INITIAL DEMO
# ==========================================

def seed_database_if_empty():
    if ScanHistory.query.count() == 0:
        demo_items = [
            (
                "Link Check",
                "http://sbi-kyc-verification.top/login",
                95,
                "HIGH RISK",
                "Brand Spoofing, Phishing Trigger",
                json.dumps([
                    {"severity": "critical", "title": "Potential Brand Impersonation: 'SBI'", "desc": "Domain mimics State Bank of India but is registered on fraudulent domain."},
                    {"severity": "high", "title": "Phishing Keyword Found: 'kyc-verification'", "desc": "Fake KYC trap to harvest net banking credentials."}
                ]),
                json.dumps([
                    "DO NOT open this link or enter passwords.",
                    "Report immediately to 1930 / cybercrime.gov.in."
                ])
            ),
            (
                "Message Check",
                "URGENT: Your electricity power will be disconnected at 9:30 tonight. Call officer at 9845211029.",
                80,
                "HIGH RISK",
                "Electricity Bill Disconnection Threat",
                json.dumps([
                    {"severity": "high", "title": "Electricity Bill Disconnection Threat", "desc": "Panic-inducing scam claiming power cutoff tonight."},
                    {"severity": "medium", "title": "Unofficial Mobile Number Given", "desc": "Asks victim to call a personal 10-digit number."}
                ]),
                json.dumps([
                    "Do NOT call the number.",
                    "Verify bill status on your electricity board's official app."
                ])
            ),
            (
                "Payment Check",
                "To: army_cisf_officer@upi | ₹8,500",
                85,
                "HIGH RISK",
                "Army / Official Impersonation",
                json.dumps([
                    {"severity": "high", "title": "Army / CISF Official Impersonation", "desc": "Prevalent marketplace scam using stolen Army ID badges."},
                    {"severity": "high", "title": "Advance Deposit Requested", "desc": "Demands advance booking fee before meeting in person."}
                ]),
                json.dumps([
                    "STOP! Do not send money.",
                    "Insist on face-to-face inspection and payment upon delivery."
                ])
            ),
            (
                "Link Check",
                "https://amazon.in/orders",
                10,
                "LOW RISK",
                "Verified Domain",
                json.dumps([
                    {"severity": "info", "title": "Legitimate Domain", "desc": "Genuine Amazon India official domain with valid SSL encryption."}
                ]),
                json.dumps([
                    "Standard precautions apply. Verify SSL certificate."
                ])
            ),
            (
                "QR Code Check",
                "QR: upi://pay?pa=refund_desk09@ybl&pn=CustomerDesk&am=5000",
                90,
                "HIGH RISK",
                "QR Receive Money Fraud",
                json.dumps([
                    {"severity": "critical", "title": "Scan QR to Receive Money Trick", "desc": "Scanning this QR code will DEDUCT ₹5,000 from your account, not credit you!"}
                ]),
                json.dumps([
                    "Never scan QR codes or enter UPI PIN to receive refunds or lottery winnings."
                ])
            ),
            (
                "Message Check",
                "Earn ₹3000-5000 daily working from home by rating YouTube videos. Join our Telegram group now.",
                75,
                "HIGH RISK",
                "Work From Home / Task Scam",
                json.dumps([
                    {"severity": "high", "title": "Part-Time Task Scam", "desc": "Promises lucrative pay for simple rating tasks, later locks funds in prepaid tasks."}
                ]),
                json.dumps([
                    "Block the Telegram recruiter.",
                    "Legitimate companies never require money deposits to work."
                ])
            ),
            (
                "Payment Check",
                "To: verified_merchant@hdfcbank | ₹1,200",
                15,
                "LOW RISK",
                "Standard Payment",
                json.dumps([
                    {"severity": "info", "title": "Registered Merchant VPA", "desc": "Standard corporate merchant account handle with no high-risk flags."}
                ]),
                json.dumps([
                    "Always confirm recipient name in your payment app before entering PIN."
                ])
            )
        ]

        for item in demo_items:
            scan = ScanHistory(
                scan_type=item[0],
                input_data=item[1],
                risk_score=item[2],
                risk_level=item[3],
                threat_category=item[4],
                findings_json=item[5],
                recommendations_json=item[6]
            )
            db.session.add(scan)
        db.session.commit()
        print("Database seeded with initial security scans.")


if __name__ == "__main__":
    with app.app_context():
        db.create_all()
        seed_database_if_empty()

    app.run(debug=True, port=5000)