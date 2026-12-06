# Password Vault

خزنة كلمات مرور شخصية. كل سجل يُشفَّر (AES-256-GCM) داخل المتصفح قبل إرساله إلى Cloud Firestore.

## هيكل المشروع

```
password-manager/
├── .github/workflows/pages.yml   نشر تلقائي إلى GitHub Pages عند كل push
├── public/                       الموقع نفسه (هذا ما يُنشر)
│   ├── index.html  style.css  .nojekyll
│   └── js/app.js
├── firestore.rules               انسخه إلى Firebase Console ← Firestore ← Rules ← Publish
├── netlify/functions/api.js      خادم MCP اختياري (لربط Gemini) — لا يعمل على GitHub Pages
├── public/authorize.html  js/authorize.js   صفحة موافقة الربط (تتبع الخادم أعلاه)
├── netlify.toml  firebase.json  package.json
├── deploy.ps1   run-local.ps1
└── README.md
```

## التشغيل محلياً
```powershell
./run-local.ps1
```

## النشر على GitHub Pages
1. أنشئ مستودعاً على GitHub وارفع المشروع (انظر الأوامر أدناه).
2. المستودع ← Settings ← Pages ← Build and deployment ← Source: **GitHub Actions**.
3. أضف `abdelwadoud-jbel.github.io` في Firebase Console ← Authentication ← Settings ← Authorized domains.
4. Actions ← Deploy to GitHub Pages ← Run workflow (أو ادفع أي تعديل).
5. الرابط: `https://abdelwadoud-jbel.github.io/passwordweb/`

```powershell
git init
git add .
git commit -m "Password Vault"
git branch -M main
git remote add origin https://github.com/abdelwadoud-jbel/passwordweb.git
git push -u origin main
```
وللتحديثات لاحقاً: `./deploy.ps1 "وصف التعديل"`.

## ملاحظات GitHub Pages
- استضافة ثابتة فقط: ملفا `_headers` و`_redirects` لا يُطبَّقان، وسياسة الأمان (CSP) موجودة داخل `index.html` عبر meta.
- الاستضافة المجانية تتطلب مستودعاً عاماً. لا تضع فيه أي مفتاح سري أبداً (`.gitignore` يمنع الشائع منها). إعدادات Firebase Web العلنية ليست سرية، وحمايتك من التشفير ومن `firestore.rules`.

## ربط Gemini (اختياري، غير مفعّل حالياً)
يحتاج خادم MCP منفصلاً، لأن GitHub Pages لا يشغّل دوال. الكود جاهز في `netlify/functions/api.js` (+ `public/authorize.html`) ويمكن نقله إلى Vercel أو غيره.
- حتى ينشر الخادم يبقى `MCP_ORIGIN` في `public/js/app.js` فارغاً، فتظهر الميزة معطّلة في الإعدادات.
- بعد نشر الخادم: ضع عنوانه في `MCP_ORIGIN`، وأضف `FIREBASE_SERVICE_ACCOUNT` في إعدادات الاستضافة، وأضف دومين الخادم في Firebase ← Authorized domains.

## فحص التسريبات
اختياري من الإعدادات ← الأمان. يُرسل أول 5 خانات من بصمة SHA-1 فقط إلى Have I Been Pwned.
