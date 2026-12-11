# -*- coding: utf-8 -*-
"""v80.5 — P2: تصنيف الأسرار الخماسي.

المشكلة من تشغيلة لايف #9: كل تطابق regex (authorization_api /
authorization_basic / possible_Creds / twilio_account_sid /
twilio_app_sid) اتعرض كأنه «سر عالي الخطورة» — مع إن Twilio
Account/App SID معرّفات علنية بالتصميم، وpossible_Creds جوه
jquery.min.js قيمة اختبارية في مكتبة علنية.

التصنيفات: Secret Pattern / Public Identifier /
Placeholder-Test Value / Verified Exposed Secret /
Out-of-Scope Reference. القيم نفسها مش بتوصل للمحرك أصلًا
(المحوّلات بترميها بنيويًا) — والاختبارات هنا بقيم تركيبية
بنفس الشكل بس، ممنوع نسخ أي قيمة مرشحة حقيقية.
"""
import importlib.util
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAIL = []


def check(name, cond, extra=''):
    print(('✅' if cond else '❌') + ' ' + name +
          ((' — ' + str(extra)) if extra else ''))
    if not cond:
        FAIL.append(name)


def load(mod_name, rel):
    spec = importlib.util.spec_from_file_location(
        mod_name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


S = load('summarize_v805_secrets', 'scanner/summarize.py')
DOM = 'lilikids1.com'


def one(rep):
    fs = S.build_structured('full', DOM, rep)
    assert len(fs) == 1, fs
    return fs[0]


# --- 1: Twilio Account SID على أصل داخلي = معرّف علني ---
f = one('=== secretfinder ===\n'
        'SECFIND twilio_account_sid in https://lilikids1.com/assets/app.js x1\n')
check('twilio_account_sid داخلي: Public Identifier',
      f['secret_class'] == 'Public Identifier', f.get('secret_class'))
check('المعرّف العلني: CVSS صفر وخطورة معلوماتية وثقة منخفضة',
      f['cvss'] == 0.0 and f['severity'] == 'معلوماتية'
      and f['confidence'] == 'low')
check('القيد بيوسمها صراحة: معرّف علني — مش سر مكشوف',
      'Public Identifier' in f['limitations']
      and 'مش سر مكشوف' in f['limitations'], f['limitations'])

f = one('=== secretfinder ===\n'
        'SECFIND twilio_app_sid in https://lilikids1.com/assets/app.js x1\n')
check('twilio_app_sid داخلي: Public Identifier برضه',
      f['secret_class'] == 'Public Identifier', f.get('secret_class'))

# --- 2: نمط عام على أصل داخلي = Secret Pattern بس ---
f = one('=== secretfinder ===\n'
        'SECFIND authorization_api in https://lilikids1.com/assets/app.js x1\n')
check('authorization_api داخلي: Secret Pattern (مش «سر مكشوف»)',
      f['secret_class'] == 'Secret Pattern'
      and f['status'] == 'Potential', f.get('secret_class'))
check('Secret Pattern: الخطورة زي ما هي (7.0) بس الثقة منخفضة',
      f['cvss'] == 7.0 and f['confidence'] == 'low')

# --- 3: possible_Creds جوه مكتبة علنية معروفة = قيمة اختبارية ---
f = one('=== secretfinder ===\n'
        'SECFIND possible_Creds in https://lilikids1.com/js/jquery.min.js x1\n')
check('possible_Creds في jquery.min.js: Placeholder / Test Value',
      f['secret_class'] == 'Placeholder / Test Value',
      f.get('secret_class'))
check('القيمة الاختبارية: CVSS صفر',
      f['cvss'] == 0.0)

f = one('=== secretfinder ===\n'
        'SECFIND aws_key_example in https://lilikids1.com/assets/app.js x1\n')
check('نمط فيه example: Placeholder / Test Value',
      f['secret_class'] == 'Placeholder / Test Value',
      f.get('secret_class'))

# --- 4: نفس الأنماط على هوست خارجي = Out-of-Scope Reference ---
f = one('=== secretfinder ===\n'
        'SECFIND twilio_account_sid in https://cdn.assets.salla.network/js/x.js x1\n')
check('twilio_account_sid خارجي: Out-of-Scope Reference (النطاق أولًا)',
      f['secret_class'] == 'Out-of-Scope Reference'
      and f['status'] == 'Out of Scope', f.get('secret_class'))

# --- 5: تجميع الأصل الواحد — 5 أنماط في ticketing = نتيجة واحدة ---
rep = ('=== secretfinder ===\n'
       'SECFIND authorization_api in https://cdn.assets.salla.network/js/ticketing-system.es.js x1\n'
       'SECFIND authorization_basic in https://cdn.assets.salla.network/js/ticketing-system.es.js x2\n'
       'SECFIND possible_Creds in https://cdn.assets.salla.network/js/ticketing-system.es.js x1\n'
       'SECFIND twilio_account_sid in https://cdn.assets.salla.network/js/ticketing-system.es.js x1\n'
       'SECFIND twilio_app_sid in https://cdn.assets.salla.network/js/ticketing-system.es.js x1\n'
       'SECFIND twilio_account_sid in https://cdn.assets.salla.network/js/product-card.js x1\n'
       '=== mantra ===\n'
       '[+] https://cdn.assets.salla.network/js/product-card.js [SYNTHETIC]\n')
fs = S.build_structured('full', DOM, rep)
check('7 ضربات على أصلين = نتيجتين بس (واحدة لكل أصل)',
      len(fs) == 2, len(fs))
tick = [f for f in fs if 'ticketing' in (f.get('asset_url') or '')][0]
check('ticketing: ‏5 أنماط محفوظة كوقائع (occurrences) مش 5 نتائج',
      len(tick['occurrences']) == 5
      and tick['occurrence_count'] == 6, tick.get('occurrences'))
pc = [f for f in fs if 'product-card' in (f.get('asset_url') or '')][0]
check('product-card: أداتين (secretfinder+mantra) اتدمجوا في نتيجة واحدة',
      set(pc['tools']) == {'secretfinder', 'mantra'}
      and len(pc['occurrences']) == 2, pc.get('occurrences'))

# --- 6: بوابة «سر مكشوف موثّق» — مستحيلة من غير شكل قيمة ---
base = {'type': 'secretfinder:x', 'evidence': 'SECFIND api_key in u',
        'explainer_id': 'js-secret-pattern', 'status': 'Potential',
        'tools': ['secretfinder']}
check('من غير value_shape: البوابة مقفولة دايمًا (المحرك أعمى عن القيم)',
      S._verified_secret_gate(base) is False)
synthetic = dict(base)
synthetic['value_shape'] = {'length': 40, 'charset': 'base64',
                            'entropy': 'high'}
check('بشكل قيمة تركيبي قوي: البوابة بتفتح (الوصول للفئة ممكن بنيويًا)',
      S._verified_secret_gate(synthetic) is True)
weak = dict(base)
weak['value_shape'] = {'length': 8, 'charset': 'base64',
                       'entropy': 'high'}
check('شكل قيمة قصير: البوابة بتفضل مقفولة',
      S._verified_secret_gate(weak) is False)
check('classify_secret بشكل قيمة تركيبي: Verified Exposed Secret',
      S.classify_secret(synthetic, 'in-scope') == 'Verified Exposed Secret')
check('classify_secret من غير شكل قيمة: Secret Pattern بس',
      S.classify_secret(base, 'in-scope') == 'Secret Pattern')

# --- 7: التقرير العربي بيحمل تصنيف النمط وقيد «مش سر مثبت» ---
rep2 = ('=== secretfinder ===\n'
        'SECFIND authorization_api in https://lilikids1.com/assets/app.js x1\n')
ar = S.build_report_ar('full', DOM, rep2, [], (0, 1, 0, 0))
check('التقرير العربي: تصنيف السر ظاهر على سطر النتيجة',
      'تصنيف السر: Secret Pattern' in ar)
_f2 = S.build_structured('full', DOM, rep2)[0]
check('قيد التصنيف الكامل محفوظ في النتيجة (JSON): تطابق نمط بس',
      'تطابق نمط (regex) بس' in _f2['limitations'], _f2['limitations'])
check('التقرير العربي: توثيق النطاق ظاهر على سطر النتيجة',
      'النطاق: داخل النطاق المعتمد' in ar)
check('التقرير العربي: سطر الخطورة حسب الإثبات موجود',
      'الخطورة حسب الإثبات' in ar
      and 'تأثير متوقع' in ar)

print()
if FAIL:
    print('FAILED: %d — %s' % (len(FAIL), FAIL))
    raise SystemExit(1)
print('ALL PASS')
