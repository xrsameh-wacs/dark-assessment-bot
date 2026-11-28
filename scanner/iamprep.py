#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""مساعد تحضير فحص سياسات IAM (Parliament + Cloudsplaining).

بيفحص شجرة الريبو عن ملفات JSON شكلها سياسات IAM (فيها Statement/Effect/Action)،
وبيكتب في مجلد الإخراج:
- authdetails.json: ملف authorization-details متوافق مع Cloudsplaining،
  السياسات المدارة فيه بتشيل الـ PolicyDocument الأصلي كما هو.
- policies.txt: قائمة بأسماء ملفات السياسات الأصلية (سطر لكل ملف) عشان
  Parliament يفحصها بوضع --string.
قراءة بنيوية بس: مفيش أي بيانات اعتماد، ومفيش حاجة بتتطبع في اللوج.
"""
import json
import os
import sys

MAX_FILES = 10
MAX_BYTES = 2_000_000


def _looks_like_policy(doc):
    if not isinstance(doc, dict):
        return False
    stmts = doc.get('Statement')
    if isinstance(stmts, dict):
        stmts = [stmts]
    if not isinstance(stmts, list) or not stmts:
        return False
    for s in stmts:
        if isinstance(s, dict) and 'Effect' in s and ('Action' in s or 'NotAction' in s):
            return True
    return False


def main():
    src_dir = sys.argv[1] if len(sys.argv) > 1 else '.'
    out_dir = sys.argv[2] if len(sys.argv) > 2 else 'iam'
    os.makedirs(out_dir, exist_ok=True)
    found = []
    for root, dirs, files in os.walk(src_dir):
        dirs[:] = [d for d in dirs if d not in ('.git', 'node_modules', 'vendor')]
        for fn in sorted(files):
            if not fn.endswith('.json') or len(found) >= MAX_FILES:
                continue
            path = os.path.join(root, fn)
            try:
                if os.path.getsize(path) > MAX_BYTES:
                    continue
                with open(path, encoding='utf-8', errors='replace') as fh:
                    doc = json.load(fh)
            except Exception:
                continue
            if _looks_like_policy(doc):
                found.append((path, doc))
    if not found:
        return 0
    policies = []
    for i, (path, doc) in enumerate(found):
        name = os.path.relpath(path, src_dir)
        policies.append({
            'PolicyName': name.replace('/', '_')[:128],
            'PolicyId': 'LOCAL%d' % i,
            'Arn': 'arn:aws:iam::000000000000:policy/%s' % name.replace('/', '_')[:128],
            'Path': '/',
            'DefaultVersionId': 'v1',
            'AttachmentCount': 0,
            'IsAttachable': True,
            'PolicyVersionList': [{
                'Document': doc,
                'VersionId': 'v1',
                'IsDefaultVersion': True,
            }],
        })
        with open(os.path.join(out_dir, 'policies.txt'), 'a', encoding='utf-8') as fh:
            fh.write(path + '\n')
    auth = {
        'UserDetailList': [],
        'GroupDetailList': [],
        'RoleDetailList': [],
        'Policies': policies,
    }
    with open(os.path.join(out_dir, 'authdetails.json'), 'w', encoding='utf-8') as fh:
        json.dump(auth, fh)
    return 0


if __name__ == '__main__':
    sys.exit(main())
