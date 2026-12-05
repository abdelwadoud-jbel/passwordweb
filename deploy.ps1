# الاستخدام:  ./deploy.ps1 "وصف التعديل"
# يرفع التعديلات إلى GitHub، ثم ينشرها GitHub Actions تلقائياً على GitHub Pages.
param([string]$m = "update")
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
git add -A
git commit -m $m
git push
