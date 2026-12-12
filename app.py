import json, os, secrets, sqlite3
from pathlib import Path
from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for

ROOT = Path(__file__).resolve().parent
app = Flask(__name__)
KEY_FILE = ROOT / ".secret_key"
if not KEY_FILE.exists(): KEY_FILE.write_text(secrets.token_hex(32), encoding="utf-8")
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or KEY_FILE.read_text(encoding="utf-8").strip()
DB_PATH = ROOT / "safesignal.sqlite3"

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db

def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, session_key TEXT UNIQUE NOT NULL, audience TEXT NOT NULL DEFAULT 'student');
    CREATE TABLE IF NOT EXISTS learning_content(id INTEGER PRIMARY KEY, slug TEXT UNIQUE, title TEXT, category TEXT, audience TEXT, summary TEXT, warning_signs TEXT, safer_action TEXT);
    CREATE TABLE IF NOT EXISTS quiz_questions(id INTEGER PRIMARY KEY, prompt TEXT, choices TEXT, answer_index INTEGER, explanation TEXT, category TEXT);
    CREATE TABLE IF NOT EXISTS progress(id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id), content_id INTEGER REFERENCES learning_content(id), completed_at TEXT DEFAULT CURRENT_TIMESTAMP, UNIQUE(user_id,content_id));
    CREATE TABLE IF NOT EXISTS quiz_scores(id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id), score INTEGER, total INTEGER, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    """)
    lessons = [
    ("phishing","Phishing messages","Messages","all","Fake emails or texts rush you into clicking a link or sharing details.","Unexpected urgency; unusual sender or web address; requests for passwords, payments, or codes.","Open the official app or type the known website address yourself."),
    ("delivery","Fake delivery alerts","Messages","all","A message claims a parcel is delayed and asks for a small fee or card details.","Unexpected fee; unfamiliar link; no parcel expected.","Check tracking using the retailer or carrier's official app."),
    ("impersonation","Impersonation calls","Calls","senior","A caller pretends to be a bank, relative, or official and asks for money or codes.","Demands secrecy; asks you to move money; requests remote access or a code.","Hang up and call a trusted number you find independently."),
    ("gaming","Gaming and account takeovers","Accounts","student","A fake giveaway or login page steals account details.","Unbelievable offer; login page sent in chat; requests a password or code.","Use unique passwords, enable two-step verification, and use the official app."),
    ("shopping","Shopping and ticket scams","Shopping","student","Fake shops offer popular items, tickets, or rentals at unrealistic prices.","Gift card or bank transfer only; no independent reviews; pressure to pay off-platform.","Check the seller and use a protected payment method."),
    ("tech","Tech support pop-ups","Devices","senior","A frightening alert claims your device is infected and gives a number to call.","Pop-up says device is locked; urges a call; asks for payment or remote access.","Close the page and find support on the device maker's official website."),
    ("romance","Romance and trust scams","Social","senior","Someone builds an online relationship and eventually asks for money or financial help.","Quick declarations of love; requests for travel or medical money; pressure to keep the relationship secret.","Do not send money to someone you have not met and independently verify claims."),
    ("investment","Investment and crypto scams","Finance","all","A promoter promises unusually high or guaranteed returns on an investment.","Guaranteed profits; pressure to invest immediately; requests to transfer crypto or pay a fee to withdraw.","Pause and check with an independent, trusted financial professional."),
    ("job-task","Fake jobs and task scams","Jobs","student","A fake employer offers easy online earnings but asks for an upfront fee or deposit.","Pay to unlock work; repeated deposits to release earnings; vague company details.","Research the employer independently and never pay to receive wages."),
    ("scholarship","Scholarship fee scams","Education","student","A message claims you won a grant but asks for a processing fee or sensitive details.","Unexpected award; fee required to claim it; asks for bank details or identity documents over chat.","Check the scholarship with your school or the official provider."),
    ("rental","Rental deposit scams","Housing","student","A fake landlord asks for a deposit before you have seen a property or signed a verified agreement.","Price far below market; landlord cannot show the home; payment demanded before checks.","View the property, verify ownership or agency, and use a documented payment route."),
    ("marketplace","Marketplace payment scams","Shopping","all","A buyer or seller moves a marketplace deal to private chat and pushes an unusual payment method.","Overpayment story; gift card or courier fee; pressure to leave the platform.","Keep messages and payment within the marketplace's protected process."),
    ("charity","Fake charity appeals","Donations","all","A fake fundraiser uses a crisis or emotional story to collect donations.","Unverified organization; payment to a personal account; urgency and no clear information.","Donate through the charity's official website after checking it independently."),
    ("bank-transfer","Invoice and bank detail changes","Finance","senior","A message claims a regular bill's bank details have changed.","Unexpected account change; pressure to pay today; sender address differs slightly.","Verify changed payment details by calling a known number before sending money."),
    ("tax-refund","Tax refund messages","Government","senior","A text or email promises a refund and asks for identity or bank details.","Unexpected refund; link to a lookalike government page; requests a fee or sign-in code.","Visit the official government website directly to check any tax notice."),
    ("utility","Utility shutoff threats","Utilities","senior","A caller or text threatens to disconnect electricity or water unless paid immediately.","Immediate shutoff threat; demands gift cards or instant transfer; caller will not allow a callback.","Contact the utility using a number printed on a real bill."),
    ("subscription","Fake subscription renewal","Billing","all","A notice says a subscription renewed for a large amount and gives a number to dispute it.","Unexpected charge; urgent refund call number; asks to install remote access software.","Check billing in the official account app and contact support from there."),
    ("social-recovery","Social media account recovery scam","Accounts","student","A stranger claims they can recover a locked account if you share a code or pay them.","Requests sign-in code; promises guaranteed recovery; asks for payment by gift card.","Use the platform's official account recovery process and keep codes private."),
    ("qr-parking","QR code payment swap","Payments","all","A QR sticker on a parking meter sends you to a payment page.","Sticker placed over the original code; unusual web address; asks for card details unrelated to the parking app.","Use the official parking app or type its address yourself."),
    ("fake-update","Fake software update alert","Devices","senior","A web page claims your device is out of date and offers a download button.","Unexpected alert in a browser; download hosted on an unfamiliar site; pressure to install now.","Check for updates in device settings or the software maker's official app."),
    ("mfa-fatigue","Repeated sign-in approval prompts","Accounts","all","A person receives repeated login approvals they did not request, then a caller asks them to approve one.","Unexpected repeated prompts; caller asks to approve to stop them; unknown login location.","Deny prompts you did not start, change your password, and contact the service directly."),
    ("voice-clone","Impersonation voice message","Calls","senior","A voice message that sounds like a relative urgently asks for money and secrecy.","Unexpected emergency; request to transfer money; cannot answer a personal verification question.","Call the relative back on a saved number and check with another family member."),
    ("student-loan","Student loan relief fee","Education","student","A service promises to erase student debt for an upfront fee.","Guaranteed debt cancellation; asks for account login; charges to submit a free form.","Contact your lender or official student aid office directly."),
    ("delivery-safe","Expected delivery update","Messages","all","A delivery update tells you to check tracking in the carrier's official app without asking for a fee.","No urgent payment demand; no password or code request; directs you to open the official app.","Check that you are expecting a parcel and use the carrier's official app."),
    ("school-safe","Expected school notice","Education","student","A routine school notice asks students to sign in through the usual school portal.","No surprise threat; uses the established portal; does not ask for a code by reply.","Open the school portal using its saved bookmark or known web address."),
    ("bank-safe","Routine bank alert","Finance","senior","A bank alert says a new statement is ready and asks you to open the bank's official app.","No link to sign in; no urgent threat; no request to share a code.","Open the bank app independently and review the statement there.")

    ]
    conn.executemany("INSERT OR IGNORE INTO learning_content(slug,title,category,audience,summary,warning_signs,safer_action) VALUES(?,?,?,?,?,?,?)", lessons)
    quiz = [
    ("A text says your bank account will be locked and asks for a one-time code. What should you do?",["Tap the link quickly","Contact the bank through its official app or trusted number","Reply to the message"],1,"Never share one-time codes through a message link. Contact the bank through a trusted channel.","Phishing"),
    ("Someone claiming to be support asks you to install remote access software. What is safest?",["Install it","Contact support using its official website","Give your password"],1,"Unexpected support requests can be fake. Find the official support contact yourself.","Tech support"),
    ("A ticket seller requests payment by gift card. What is a warning sign?",["The gift card payment","The ticket is digital","The seller has a photo"],0,"Gift cards are hard to recover and are a common scam payment request.","Shopping"),
    ("A caller asks you to move savings to a safe account immediately. What should you do?",["Follow their instructions","Hang up and call your bank using a known number","Share a verification code"],1,"Hang up and independently contact your bank.","Impersonation"),
    ("A gaming friend asks for a code sent to your phone. What is safest?",["Send it if the name looks familiar","Keep it private and contact them another way","Post it in chat"],1,"Codes can let someone take over an account. Keep them private.","Account security")
    ]
    conn.executemany("INSERT OR IGNORE INTO quiz_questions(prompt,choices,answer_index,explanation,category) VALUES(?,?,?,?,?)", [(p,json.dumps(c),a,e,k) for p,c,a,e,k in quiz])
    conn.commit()
    conn.close()

@app.before_request
def identify_user():
    if request.method == "POST":
        submitted = request.form.get("_csrf", "")
        expected = session.get("_csrf", "")
        if not expected or not secrets.compare_digest(submitted, expected): abort(400)
    key = session.setdefault("user_key", secrets.token_urlsafe(24))
    database = db()
    database.execute("INSERT OR IGNORE INTO users(session_key) VALUES(?)", (key,))
    g.user = database.execute("SELECT * FROM users WHERE session_key=?", (key,)).fetchone()

@app.teardown_appcontext
def close_db(error=None):
    database = g.pop("db", None)
    if database: database.close()

@app.context_processor
def common():
    session.setdefault("_csrf", secrets.token_urlsafe(24))
    return {"csrf_token":session["_csrf"],"audience":g.user["audience"],"links":[("home","Home","/"),("dashboard","Dashboard","/dashboard"),("learn","Learn","/learn"),("simulator","Simulator","/simulator"),("tips","Safety tips","/tips"),("quiz","Quiz","/quiz"),("help_centre","Help centre","/help"),("about","About","/about")]}

@app.get("/")
def home(): return render_template("page.html", page="home")

@app.route("/dashboard",methods=["GET","POST"])
def dashboard():
    database=db()
    if request.method=="POST":
        role=request.form.get("audience")
        if role not in ("student","senior"): abort(400)
        database.execute("UPDATE users SET audience=? WHERE id=?",(role,g.user["id"]))
        database.commit()
        flash("Your dashboard was updated.")
        return redirect(url_for("dashboard"))
    completed=database.execute("SELECT COUNT(*) FROM progress WHERE user_id=?",(g.user["id"],)).fetchone()[0]
    total=database.execute("SELECT COUNT(*) FROM learning_content").fetchone()[0]
    scores=database.execute("SELECT * FROM quiz_scores WHERE user_id=? ORDER BY id DESC LIMIT 5",(g.user["id"],)).fetchall()
    recent=database.execute("SELECT l.title,p.completed_at FROM progress p JOIN learning_content l ON l.id=p.content_id WHERE p.user_id=? ORDER BY p.id DESC LIMIT 5",(g.user["id"],)).fetchall()
    return render_template("page.html",page="dashboard",completed=completed,total=total,scores=scores,recent=recent)

@app.get("/learn")
def learn():
    items=db().execute("SELECT l.*,EXISTS(SELECT 1 FROM progress p WHERE p.user_id=? AND p.content_id=l.id) completed FROM learning_content l ORDER BY id",(g.user["id"],)).fetchall()
    return render_template("page.html",page="learn",items=items)

@app.post("/learn/<slug>/complete")
def complete(slug):
    database=db()
    item=database.execute("SELECT id FROM learning_content WHERE slug=?",(slug,)).fetchone()
    if not item: abort(404)
    database.execute("INSERT OR IGNORE INTO progress(user_id,content_id) VALUES(?,?)",(g.user["id"],item["id"]))
    database.commit()
    flash("Lesson marked complete.")
    return redirect(url_for("learn"))

SCENARIO_FAMILIES = [
("bank-code","Bank security code","SMS","Bank Security · alert-check.example","Your account is restricted. Reply with the six-digit code we just sent to unlock it.","We noticed a sign-in attempt. Send us your one-time code so we can block the device.",True,["Asks you to share a sign-in code","Creates concern about account access","Uses an unfamiliar sender"],"Banks do not need you to send a one-time code in a message. Contact the bank through its official app."),
("delivery-fee","Parcel fee demand","SMS","Parcel Updates · parcel-help.example","Your parcel is held. Pay a small redelivery fee in 15 minutes or it will be returned.","Delivery failed. Confirm your card details at this link to arrange a new delivery.",True,["Unexpected fee","Urgent deadline","Unfamiliar payment link"],"Check deliveries in the retailer or carrier's official app."),
("school-login","School account threat","Email","School IT Desk · school-login.example","Your student account will be deleted today. Sign in here to keep your class files.","Mailbox storage is full. Enter your school password on this page to avoid losing access.",True,["Threatens account loss","Unfamiliar sign-in site","Requests a password"],"Open your school's usual portal or contact its IT team using known details."),
("game-item","Free game item offer","Chat","Game Rewards · prize-claim.example","Claim a rare skin by logging in here. Offer ends in five minutes.","I can give you free game currency. Send your password so I can add it.",True,["Unrealistic free reward","Pressure to act quickly","Requests account credentials"],"Use the game's official store and never share your password or verification code."),
("giveaway","Social media giveaway","Social","Winner Support · winner-verify.example","You won a phone. Pay a shipping fee and send your card number to claim it.","Congratulations, you are selected. Send the login code from your account to verify your prize.",True,["Unexpected prize","Fee or code required","Unverified account"],"Check giveaways on the organization's verified page. Do not pay or share codes to claim a surprise prize."),
("marketplace","Marketplace overpayment","Chat","Marketplace buyer · direct message","I paid extra by mistake. Refund the difference before the courier picks up your item.","The payment is pending. Pay my courier insurance fee and I will release the money.",True,["Overpayment or pending-payment story","Requests a separate fee","Moves payment away from platform"],"Check payment inside the marketplace app. Do not refund based on a screenshot."),
("ticket","Concert ticket resale","Social","Fan Tickets · quick-seat.example","Two front-row tickets at half price. Pay by gift card now; many buyers are waiting.","I will transfer the tickets after you send a bank transfer to this personal account.",True,["Unusually low price","Irreversible payment method","Pressure from seller"],"Use the venue's authorized ticket seller and protected payment options."),
("tech-support","Device infection alert","Browser","Security Desk · device-fix.example","Your device is infected. Call this number now and keep the page open.","Critical virus detected. Install this remote support tool so we can protect your files.",True,["Scary browser warning","Unexpected phone number","Requests remote access"],"Close the page and find device support through the manufacturer's official website."),
("family-emergency","Family emergency call","Phone","Unknown caller · private number","It's your grandson. I lost my phone. Please transfer money now and don't tell anyone.","I'm in trouble and need gift cards. Read me the codes so I can get home.",True,["Unexpected urgent money request","Asks for secrecy","Requests gift cards or transfer"],"Call your family member using a saved number and check with another trusted relative."),
("romance-money","Online relationship request","Chat","New online contact · social profile","I need help paying a travel fee so we can finally meet. Please keep this between us.","My account is frozen. Can you send money today? I promise to repay you next week.",True,["Relationship builds quickly","Money request from someone not met","Pressure for secrecy or urgency"],"Do not send money to someone you only know online. Talk it through with someone you trust."),
("job-fee","Work-from-home task","Text","Recruitment Team · easy-income.example","Earn hundreds daily. Pay a starter fee to unlock your first set of tasks.","Your balance is ready. Deposit more money to withdraw your earnings.",True,["Upfront fee to get a job","Promises unusually high pay","Requires deposits to release earnings"],"Research the employer and never pay an employer to receive wages."),
("scholarship-fee","Scholarship award notice","Email","Student Grants · awards-claim.example","You have won a scholarship. Pay a processing fee before midnight to release the award.","Your grant is approved. Send bank details and an identity photo to this email address.",True,["Unexpected award","Fee required to claim funds","Sensitive details requested by email"],"Check awards through your school or the official scholarship provider."),
("qr-payment","Parking QR code","QR page","City Parking · pay-meter.example","Scan this replacement QR to pay your parking. Enter your card before the timer expires.","Your parking session has ended. Scan here to avoid an additional penalty.",True,["Unverified QR sticker or domain","Payment card requested on unknown page","Threat of immediate penalty"],"Use the official parking app or payment method shown on the meter."),
("utility-threat","Utility shutoff threat","Phone","Energy Billing · unknown number","Your electricity will be disconnected in 30 minutes unless you pay with gift cards.","We cannot accept a callback. Transfer the overdue amount to this safe account now.",True,["Immediate shutoff threat","Gift cards or unusual transfer","Blocks independent verification"],"Call the utility using a number on a real bill."),
("subscription-refund","Subscription renewal call","Phone","Refund Department · unknown caller","Your subscription renewed for a large amount. Install this support app and we will refund it.","A payment was taken in error. Tell us your bank login so we can reverse the charge.",True,["Unexpected renewal claim","Requests remote access or bank login","Caller provides unverified contact"],"Check billing in the official account and contact support there."),
("account-recovery","Social account recovery","DM","Account Helper · recovery-agent.example","I can restore your locked profile. Send me the code you just received.","Pay me and share your email password; I know someone at the platform.",True,["Requests login code or password","Unverified recovery service","Promises guaranteed access"],"Use the platform's official account recovery page."),
("rental-deposit","Rental deposit request","Chat","Property Owner · private listing","The apartment is popular. Send a deposit before viewing and I will mail you the keys.","I am overseas. Transfer the holding fee today and I will send the lease later.",True,["Cannot view or verify the property","Deposit demanded first","Pressure to transfer to a personal account"],"Verify the property and landlord before paying or sharing identity documents."),
("delivery-safe","Expected parcel update","Email","Parcel Carrier · notices@carrier.example","Your parcel is on its way. Open the carrier's official app and enter tracking number 4821 to see progress.","We attempted your delivery. You can check the next delivery window in the carrier app.",False,["No payment or password request","No urgent threat","Directs you to official app"],"Confirm you expect a parcel and open the official app yourself."),
("school-safe","Routine school notice","Email","School Office · office@school.example","The term calendar is ready. Sign in through the usual school portal to view dates.","A new class assignment is available in your bookmarked school learning portal.",False,["Routine information","Uses the usual school portal","No request for code or payment"],"Open your saved school portal link if you want to check."),
("bank-safe","Bank statement alert","Notification","Your Bank · official app notification","Your monthly statement is ready. Open the bank app to review it.","A new statement is available in online banking. We will never ask you to reply with a sign-in code.",False,["No sign-in link in message","No urgent payment threat","Asks you to open the official app"],"Open the bank app independently and check the statement."),
("appointment-safe","Clinic appointment reminder","SMS","Community Clinic · appointment reminder","Reminder: your appointment is Tuesday at 10. Call the clinic using the number on your appointment card if you need to change it.","Your checkup is tomorrow. Please bring your appointment letter. No payment is due by text.",False,["Expected appointment context","No payment or password request","Uses existing contact details"],"Check your appointment letter or call the clinic using its known number.")
]

SIMULATOR_CASES = []
for family, name, channel, sender, message_a, message_b, suspicious, signals, explanation in SCENARIO_FAMILIES:
    for variant, message in enumerate((message_a, message_b), start=1):
        SIMULATOR_CASES.append({"id":family+"-"+str(variant),"name":name+" · example "+str(variant),"family":name,"sender":sender,"channel":channel,"message":message,"suspicious":suspicious,"signals":signals,"explanation":explanation})

@app.route("/simulator",methods=["GET","POST"])
def simulator():
    case_id=request.form.get("case") if request.method=="POST" else request.args.get("case")
    if case_id=="random": case_id=secrets.choice(SIMULATOR_CASES)["id"]
    scenario=next((item for item in SIMULATOR_CASES if item["id"]==case_id),SIMULATOR_CASES[0])
    scenario_index=SIMULATOR_CASES.index(scenario)
    previous_case=SIMULATOR_CASES[(scenario_index-1)%len(SIMULATOR_CASES)]["id"]
    next_case=SIMULATOR_CASES[(scenario_index+1)%len(SIMULATOR_CASES)]["id"]
    result=None
    if request.method=="POST":
        choice=request.form.get("choice")
        if choice not in ("suspicious","safe"): abort(400)
        result=(choice=="suspicious")==scenario["suspicious"]
    return render_template("page.html",page="simulator",result=result,scenario=scenario,cases=SIMULATOR_CASES,scenario_index=scenario_index+1,previous_case=previous_case,next_case=next_case)

@app.get("/tips")
def tips(): return render_template("page.html",page="tips")

@app.route("/quiz",methods=["GET","POST"])
def quiz():
    database=db()
    questions=database.execute("SELECT * FROM quiz_questions ORDER BY id").fetchall()
    result=None
    if request.method=="POST":
        reviewed=[]; score=0
        for q in questions:
            selected=request.form.get("q"+str(q["id"]),"")
            ok=selected.isdigit() and int(selected)==q["answer_index"]
            score+=int(ok)
            reviewed.append({"prompt":q["prompt"],"ok":ok,"explanation":q["explanation"]})
        database.execute("INSERT INTO quiz_scores(user_id,score,total) VALUES(?,?,?)",(g.user["id"],score,len(questions)))
        database.commit()
        result={"score":score,"total":len(questions),"reviewed":reviewed}
    return render_template("page.html",page="quiz",questions=questions,result=result)

@app.get("/help")
def help_centre(): return render_template("page.html",page="help")

@app.get("/about")
def about(): return render_template("page.html",page="about")

@app.get("/health")
def health(): return {"status":"ok"}

@app.template_filter("from_json")
def from_json(value): return json.loads(value)

init_db()
if __name__=="__main__": app.run(debug=os.environ.get("FLASK_DEBUG")=="1")
