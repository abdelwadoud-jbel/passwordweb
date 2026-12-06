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

## ربط Gemini (اختياري): خادم MCP على Vercel
GitHub Pages لا يشغّل دوال، لذا يعمل الخادم على Vercel (مجاني) من نفس المستودع. ملفاته: `api/index.js` و`vercel.json` و`netlify/functions/api.js` (المنطق) و`public/authorize.html`.
1. vercel.com ← Sign up with GitHub ← Add New ← Project ← استورد `passwordweb` ← Framework Preset: **Other** ← Deploy.
2. Firebase Console ← Project settings ← Service accounts ← Generate new private key (ملف JSON).
3. Vercel ← المشروع ← Settings ← Environment variables: الاسم `FIREBASE_SERVICE_ACCOUNT` والقيمة محتوى الملف كاملاً ← Save ← Deployments ← ⋯ ← **Redeploy**. (لا ترسل الملف لأحد ولا ترفعه إلى GitHub.)
4. Firebase ← Authentication ← Settings ← Authorized domains: أضف `اسم-مشروعك.vercel.app`.
5. في الخزنة: الإعدادات ← الذكاء الاصطناعي ← الصق عنوان الخادم `https://اسم-مشروعك.vercel.app` واحفظ ← وافق على التحذير وفعّل الربط ← انسخ الرابط `.../mcp`.
6. Gemini ← Settings ← Connected Apps ← Add a custom app ← الصق الرابط ← سجّل الدخول ووافق.
- إن رُفض عنوان إعادة التوجيه فأضف نطاقه في Vercel كمتغير `MCP_ALLOWED_HOSTS` (مفصولة بفواصل) ثم Redeploy.

## فحص التسريبات
اختياري من الإعدادات ← الأمان. يُرسل أول 5 خانات من بصمة SHA-1 فقط إلى Have I Been Pwned.
