# Munim Backend (free, no domain)
1. New GitHub repo "munim-backend", upload these 3 files (main.py, requirements.txt, render.yaml).
2. render.com -> sign up with GitHub -> New -> Blueprint -> select munim-backend -> Apply.
3. Wait deploy. URL like https://munim-api.onrender.com  Open /health -> {"ok":true}
4. In app repo GitHub Actions variable API_BASE = that URL. Build APK with DEMO=false:
   flutter build apk --release --dart-define=DEMO=false --dart-define=API_BASE=$API_BASE
OTP is 123456 while OTP_DEV_MODE=true. For real SMS: add MSG91 keys in Render env, set OTP_DEV_MODE=false.
Free tier sleeps after inactivity: first request takes ~50 sec. Paid $7/mo removes sleep. SQLite resets on redeploy; move to Postgres before real customers.
