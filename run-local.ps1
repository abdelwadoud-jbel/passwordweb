$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
# لا تفتح index.html بالنقر المزدوج؛ Firebase يحتاج خادماً محلياً
npx serve public
