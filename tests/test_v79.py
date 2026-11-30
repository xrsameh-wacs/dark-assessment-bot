# -*- coding: utf-8 -*-
"""اختبارات v79 — السرعة والانضباط في الفحص الشامل.

بيغطي:
أ) بروفايلات الفحص: split_profile_arg (عربي/إنجليزي، قبل الدومين
   أو بعده، الافتراضي قياسي)، وعقد التوقيع بين البوت والـ
   workflow: وضع full بيوقّع بخمس خانات (البروفايل جوه التوقيع)
   وبيبعت مدخل profile، وباقي الأوضاع توقيعها الرباعي زي ما هو
   بالحرف (مفيش مدخل profile أصلًا).
ب) الـ workflow المحضّر: مدخل profile افتراضي standard، بيئة
   الوظيفة، إعادة حساب التوقيع الخماسي في خطوة التحقق لوضع
   full بس، كاش قوالب nuclei المخصص (مفتاح بالتشغيلة واسترجاع
   بالبادئة) وخروجه من كاش الأدوات العام، وبوابات البروفايلات
   عند مواقع الاستدعاء نفسها (مش skip بس).
ج) مسح انضباط الأدلة الشامل: سطور حالة/نجاح كل الأقسام الجديدة
   (v75–v78) + سطر CORSY السام بتاع v73 — صفر نتائج موحدة من
   كلهم.
د) ثوابت متعمدة: مهلة البوت للشامل ومهلة الوظيفة زي ما هي
   (9900 ثانية / 150 دقيقة) — البروفايلات بتقلل الشغل نفسه مش
   بتزوّد المهلات. و(v80) نسخة الشجرة من الـ workflow متزامنة
   بايت ببايت مع المحضّرة (فيها profile بنفس إعداداته بالظبط)،
   واتفاق كامل بين أسماء مدخلات البوت والمدخلات المعلنة في
   الـ workflow — مفيش مدخل بيتبعت مش معلن، ومفيش مدخل معلن
   البوت مش بيبعته في وضع ما.
"""
import hashlib
import hmac as hmac_mod
import importlib.util
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'scanner'))
import summarize as S  # noqa: E402

FAIL = []


def check(name, cond, extra=''):
    if cond:
        print('✅ %s' % name)
    else:
        print('❌ %s %s' % (name, extra))
        FAIL.append(name)


D = 'example.com'
spec = importlib.util.spec_from_file_location(
    'botmod79', os.path.join(ROOT, 'bot', 'bot.py'))
bot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bot)

# ============================================================ أ =====
check('أ: بروفايل عربي بعد الدومين',
      bot.split_profile_arg(['example.com', 'سريع']) == ('fast', ['example.com']))
check('أ: بروفايل عربي قبل الدومين',
      bot.split_profile_arg(['عميق', 'example.com']) == ('deep', ['example.com']))
check('أ: بروفايل إنجليزي',
      bot.split_profile_arg(['example.com', 'deep']) == ('deep', ['example.com']))
check('أ: من غير بروفايل = قياسي',
      bot.split_profile_arg(['example.com']) == ('standard', ['example.com']))
check('أ: كلمة شبه البروفايل مش بروفايل (بتفضل في الوسائط)',
      bot.split_profile_arg(['example.com', 'سريعع']) == ('standard', ['example.com', 'سريعع']))

captured = {}
bot.missing_config = lambda: []
bot.new_job = lambda u, c, t, d: 999
bot.set_job = lambda *a, **k: None
bot.gh = lambda method, path, payload=None, raw=False: captured.update(payload or {}) or {'ok': True}
bot.SCAN_KEY = 'test-key'
_jid, err = bot.dispatch('full', D, 123, 42, profile='deep')
inp = captured['inputs']
expect = hmac_mod.new(b'test-key', ('full|%s|123|%s|deep' % (D, inp['ts'])).encode(),
                      hashlib.sha256).hexdigest()
check('أ: إرسال full بيبعت profile وبيوقّع بخمس خانات',
      err is None and inp.get('profile') == 'deep' and inp['sig'] == expect,
      str(inp))
captured.clear()
bot.dispatch('full', D, 123, 42)
inp = captured['inputs']
expect = hmac_mod.new(b'test-key', ('full|%s|123|%s|standard' % (D, inp['ts'])).encode(),
                      hashlib.sha256).hexdigest()
check('أ: full من غير بروفايل صريح = standard موقع خماسيًا',
      inp.get('profile') == 'standard' and inp['sig'] == expect, str(inp))
import nightwatch_run as NR  # noqa: E402
_p, _pl = NR.build_dispatch('owner/repo', D, 123, 'test-key', '1700000000')
check('أ: مشغّل الحراسة الليلية على نفس عقد v79 (توقيع خماسي + profile)',
      _pl['inputs'].get('profile') == 'standard'
      and _pl['inputs']['sig'] == hmac_mod.new(
          b'test-key', b'full|example.com|123|1700000000|standard',
          hashlib.sha256).hexdigest(), str(_pl))
captured.clear()
bot.dispatch('nuclei', D, 123, 42)
inp = captured['inputs']
expect = hmac_mod.new(b'test-key', ('nuclei|%s|123|%s' % (D, inp['ts'])).encode(),
                      hashlib.sha256).hexdigest()
check('أ: باقي الأوضاع توقيعها الرباعي الأصلي ومفيش مدخل profile',
      'profile' not in inp and inp['sig'] == expect, str(inp))

# ============================================================ ب =====
import yaml  # noqa: E402
wf = open(os.path.join(ROOT, 'workflows-prepared', 'scan.yml'), encoding='utf-8').read()
wfj = yaml.safe_load(wf)
check('ب: الـ workflow المحضّر YAML سليم ولسه 35 وظيفة', len(wfj['jobs']) == 35)
inputs = wfj[True]['workflow_dispatch']['inputs']
check('ب: مدخل profile موجود وافتراضيه standard',
      inputs['profile']['default'] == 'standard'
      and inputs['profile']['required'] is False)
scan = wfj['jobs']['scan']
check('ب: بيئة وظيفة scan شايلة PROFILE من المدخل',
      scan['env'].get('PROFILE') == '${{ inputs.profile }}')
steps = {st.get('name', ''): st for st in scan['steps']}
val = steps['Validate input, verify signed owner request, SSRF guard']['run']
check('ب: خطوة التحقق بتعيد حساب التوقيع الخماسي لـ full بس',
      '"${TOOL}|${DOMAIN}|${CHAT}|${TS}|${PROFILE}"' in val
      and 'if [ "$TOOL" = "full" ]' in val)
cache_steps = [st for st in scan['steps'] if 'nuclei templates' in st.get('name', '')]
main_cache = [st for st in scan['steps'] if st.get('name', '').startswith('Cache tool installs')][0]
check('ب: كاش nuclei مخصص بمفتاح تشغيلة واسترجاع بالبادئة',
      len(cache_steps) == 1
      and 'nuclei-templates-v1-${{ github.run_id }}' in str(cache_steps[0])
      and 'nuclei-templates-v1-' in str(cache_steps[0]))
check('ب: ~/nuclei-templates خرج من كاش الأدوات العام',
      'nuclei-templates' not in str(main_cache['with']['path']))
run_block = steps['Run orchestrated scan (assessment only, non-destructive)']['run']
for tool_name in ('harvester', 'dnstwist', 'gowitness', 'internetdb',
                  'asnmap', 'trustymail', 'wapiti', 'exposurecheck',
                  'versioncve'):
    check('ب: بوابة سريع عند موقع استدعاء %s' % tool_name,
          ('skip_tool %s "بروفايل سريع' % tool_name) in run_block)
check('ب: مجموعة المحتوى ببواباتها التلاتة (سريع/قياسي/عمق)',
      'skip_tool dirsearch "بروفايل قياسي' in run_block
      and 'skip_tool ferox "بروفايل سريع' in run_block
      and 'run_tool dirhunt 1000' in run_block)
check('ب: بوابات المجموعات محروسة بـ TOOL=full (الأوضاع المنفصلة زي ما هي)',
      '[ "$TOOL" = full ] && [ "$PROFILE" = fast ]' in run_block
      and '[ "$TOOL" = full ] && [ "$PROFILE" = standard ]' in run_block)

# ============================================================ ج =====
status_reports = {
    'crtsh': '',
    'gowitness': '',
    'webexposure': '',
    'headeraudit': 'HEADER مفيش مشاكل ترويسات أو كوكيز في الردود المفحوصة',
    'exposurecheck': 'EXPOSURECHECK مفيش نطاقات متدلية ولا حاويات عامة',
    'versioncve': 'VERSCVE مفيش مطابقات إصدار/ثغرات من NVD للبصمات المكتشفة',
    'internetdb': 'INTERNETDB مفيش بيانات InternetDB للعناوين المكتشفة',
    'nuclei': '',
    'cmseek': 'CMSEEK مفيش بصمة CMS معروفة',
    'corsy': 'CORSY: مفيش مخرجات JSON صالحة',
}
for sec, body in status_reports.items():
    st = S.build_structured('full', D, '=== %s ===\n%s' % (sec, body))
    check('ج: سطور حالة قسم %s = صفر نتائج' % sec, st == [], str(st))

# ============================================================ د =====
check('د: مهلة البوت للفحص الشامل زي ما هي (9900)',
      bot.TIMEOUTS['full'] == 9900)
check('د: مهلة وظيفة scan زي ما هي (150 دقيقة)',
      scan['timeout-minutes'] == 150)
tree_wf = open(os.path.join(ROOT, '.github', 'workflows', 'scan.yml'), encoding='utf-8').read()
check('د: نسخة الشجرة من الـ workflow مطابقة للمحضّرة بايت ببايت (تزامن v80 الكامل)',
      tree_wf == wf)
tree_inputs = yaml.safe_load(tree_wf)[True]['workflow_dispatch']['inputs']
check('د: profile موجود في نسخة الشجرة وبنفس إعدادات المحضّرة بالظبط (وصف/افتراضي/إلزامية)',
      tree_inputs.get('profile') == inputs['profile']
      and tree_inputs['profile']['default'] == 'standard'
      and tree_inputs['profile']['required'] is False)
captured.clear()
bot.dispatch('full', D, 123, 42)
full_names = set(captured['inputs'])
captured.clear()
bot.dispatch('nuclei', D, 123, 42)
other_names = set(captured['inputs'])
declared = set(inputs)
check('د: اتفاق البوت والـ workflow — كل اللي البوت بيبعته معلن، وكل معلن بيتبعت في وضع ما',
      full_names | other_names == declared
      and full_names <= declared and other_names <= declared,
      str((sorted(full_names), sorted(other_names), sorted(declared))))
check('د: وضع full بيبعت كل المدخلات المعلنة في الـ workflow بالظبط',
      full_names == declared, str(sorted(full_names)))

print()
if FAIL:
    print('النتيجة: %d فشل: %s' % (len(FAIL), FAIL))
    sys.exit(1)
print('النتيجة: كل فحوصات v79 نجحت ✅')
