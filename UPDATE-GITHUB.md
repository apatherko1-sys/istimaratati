# تحديث نسخة GitHub Pages

هذه الحزمة تحتوي على نسخة `index.html` سليمة الصياغة، وتحافظ على التصميم البرتقالي والأخضر. أضيف كاشف مبكر لأخطاء JavaScript حتى تظهر رسالة على الصفحة بدلاً من بقاء الواجهة صامتة عند حدوث خطأ.

## أوامر Termux

بعد تنزيل ملف ZIP إلى مجلد Downloads، نفّذ:

```bash
mkdir -p ~/istimaratati-fixed
unzip -o ~/storage/downloads/*إصلاح*الأزرار*.zip -d ~/istimaratati-fixed
cp ~/istimaratati-fixed/istimaratati-pro/index.html ~/istimaratati/istimaratati-pro/index.html
cp ~/istimaratati-fixed/istimaratati-pro/config.js ~/istimaratati/istimaratati-pro/config.js
cp ~/istimaratati-fixed/istimaratati-pro/README.md ~/istimaratati/istimaratati-pro/README.md
cp ~/istimaratati-fixed/istimaratati-pro/supabase-schema.sql ~/istimaratati/istimaratati-pro/supabase-schema.sql
cd ~/istimaratati/istimaratati-pro
```

لفحص JavaScript:

```bash
python - <<'PY'
import re
from pathlib import Path
s = Path('index.html').read_text()
scripts = re.findall(r'<script(?:\s[^>]*)?>(.*?)</script>', s, re.S)
Path('check-app.js').write_text(scripts[-1])
print('تم استخراج السكربت الرئيسي')
PY
node --check check-app.js
```

إذا لم يظهر أي خطأ، ارفع التحديث:

```bash
git add index.html config.js README.md supabase-schema.sql
git commit -m "Restore working form builder JavaScript"
git push origin main
```

لا ترفع مفاتيح سرية. ملف `config.js` في هذه الحزمة لا يحتوي على مفاتيح.
