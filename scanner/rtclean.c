/* rtclean — v80.3.4: حذف آمن مثبّت على موصّلات مفتوحة (FD-anchored)
 * لجذر الإخراج، بديل كامل عن rm/rm -rf في تنظيف مخرجات run_tool.
 *
 * v80.3.5: إصلاح هروب '..' في أهداف الروابط المطلقة. النسخة اللي
 * فاتت كانت بتتحقق إن هدف الرابط المطلق بيبدأ بـ ROOT + '/' وبعدين
 * بترجّع مكوّناته حرفيًا من غير تطبيع، فهدف زي ROOT/../outside كان
 * بيعدّي الفحص وبيوصل الاجتياز لمكوّن '..' بيتنفذ بـ openat على
 * موصّل الجذر نفسه فبيفتح أب الجذر وبيتمسح ملف برّه (O_NOFOLLOW ما
 * بيمنعش '..' لأنه مش رابط). الإصلاح: abs_target_comps بيطبّع
 * المكوّنات بمكدّس قبل أي اجتياز ('.' بتتشال، و'..' بترجّع خطوة،
 * وأي '..' بتطلع فوق الجذر = رفض)، ومكوّنات PREFIX بتعدّي على نفس
 * انضباط المكدّس (كانت بتتدفع حرفيًا)، والاجتياز نفسه بيرفض أي
 * مكوّن '.'/'..' يوصله كدفاع إضافي — '..' عمرها ما بتتمّرر لـ
 * openat كمكوّن عادي في أي مسار.
 *
 * الاستخدام: rtclean <ROOT> <PREFIX> <PATH>
 *   ROOT   = المسار الفيزيائي المطلق لجذر الإخراج (RT_ROOT من pwd -P).
 *   PREFIX = موضع التشغيل الحالي نسبةً للجذر ("" = الجذر نفسه،
 *            "src" = out/src في وظيفة code)، PATH معلن نسبةً لموضع
 *            التشغيل ده (زي ../code1.json أو sec-x.txt أو مطابق glob).
 *
 * نموذج الأمان:
 *  - الجذر بيتفتح مرة واحدة بـ O_DIRECTORY|O_NOFOLLOW وموصّله هو
 *    المرساة؛ كل تنقّل بعد كده بـ openat نسبي لموصّلات مجلدات مفتوحة
 *    ومتحقق منها، وكل حذف بـ unlinkat على (موصّل أب متحقق منه + اسم).
 *    مفيش أي إعادة حلّ لنص مسار كامل بعد فتح المرساة، فتبديل أي مكوّن
 *    وسيط برابط أثناء التنظيف مش بيقدر يوجّه الحذف برّه الشجرة
 *    المفتوحة: يا إما الفتح بـ O_NOFOLLOW بيفشل ELOOP (بيتعامل كرابط)،
 *    يا إما الموصّل المفتوح مثبّت على الـ inode الحقيقي اللي اتفتح.
 *  - الرابط الرمزي في أي موضع: الأخير بيتمسح هو بس بـ unlinkat من
 *    غير فتح هدفه أبدًا؛ والوسيط بيتحلّ نصيًا (readlinkat) وبيتعاد
 *    اجتيازه من المرساة مكوّن مكوّن بـ O_NOFOLLOW — الهدف المطلق
 *    لازم يفضل تحت ROOT نصيًا، والنسبي بيتحلّ على مكدّس المكوّنات،
 *    وأي خروج = رفض. الحلّ هنا إعادة اجتياز متحقق منه، مش تتبّع.
 *  - الأب اللي مش مجلد (ملف عادي/رابط متدلّي/أي نوع تاني) = رفض
 *    صريح قبل أي حذف (إصلاح نقطة v80.3.3 العمياء).
 *  - المسارات المطلقة، والمكوّنات الفاضية الناتجة عن كسر المكدّس،
 *    و'.'/'..' في الموضع الأخير، وحذف الجذر نفسه = رفض.
 *
 * أكواد الخروج: 0 = اتنضف (أو مفيش حاجة موجودة أصلًا تحت المسار)،
 * 2 = رفض (مسار غير صالح/خارج الجذر/أب غير صالح)، 3 = فشل حذف فعلي.
 * سبب الرفض/الفشل بيطبع على stderr. مفيش أي fallback لـ rm.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <dirent.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/types.h>

#define MAXCOMP   256   /* أقصى عدد مكوّنات في المسار المتحلّل */
#define MAXDEPTH  64    /* أقصى عمق اجتياز بموصّلات مفتوحة */
#define MAXLINK   40    /* أقصى عدد حلول روابط في مسار واحد */

static const char *g_root_abs;  /* ROOT بعد شيل الشرطات الأخيرة */

static int reject(const char *what, const char *why)
{
    fprintf(stderr, "مرفوض: %s (%s)\n", what, why);
    return 2;
}

static int fail(const char *what, const char *why)
{
    fprintf(stderr, "فشل حذف: %s (%s)\n", what, why);
    return 3;
}

/* نسخة قابلة للتعديل من المسار، مقسومة لمكوّنات (الشرطات المتكررة
 * بتتخطى، والشرطات الأخيرة بتتشال — معادل _rt_norm في الشل). */
struct comps { char *buf; char *v[MAXCOMP]; int n; };

static int split_comps(const char *path, struct comps *c)
{
    c->buf = strdup(path);
    if (!c->buf) return -1;
    c->n = 0;
    char *p = c->buf;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        if (c->n >= MAXCOMP) { free(c->buf); return -1; }
        c->v[c->n++] = p;
        while (*p && *p != '/') p++;
        if (*p) *p++ = '\0';
    }
    return 0;
}

static void free_comps(struct comps *c) { free(c->buf); c->buf = NULL; c->n = 0; }

/* حذف محتويات مجلد مفتوح (بموصّله) تكراريًا من غير أي تتبّع روابط:
 * كل طفل بيتفحص بـ fstatat AT_SYMLINK_NOFOLLOW على موصّل الأب،
 * والرابط/الملف بيتمسح بـ unlinkat، والمجلد الحقيقي بيتفتح
 * بـ O_NOFOLLOW وبيتفرّغ وبعدين بيتمسح بـ AT_REMOVEDIR. */
static int empty_dir(int dfd, int depth)
{
    if (depth > MAXDEPTH) return fail("عمق المجلدات", "تجاوز حد العمق");
    int dupfd = dup(dfd);
    if (dupfd < 0) return fail("dup", strerror(errno));
    DIR *d = fdopendir(dupfd);
    if (!d) { close(dupfd); return fail("fdopendir", strerror(errno)); }
    int rc = 0;
    struct dirent *e;
    while (rc == 0 && (e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        struct stat st;
        if (fstatat(dfd, e->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
            if (errno == ENOENT) continue;   /* اتشال في سباق — مش فشل */
            rc = fail(e->d_name, strerror(errno));
            break;
        }
        if (S_ISDIR(st.st_mode)) {
            int cfd = openat(dfd, e->d_name,
                             O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (cfd < 0) {
                if (errno == ELOOP) {   /* اتبدّل لرابط — امسح الرابط بس */
                    if (unlinkat(dfd, e->d_name, 0) < 0 && errno != ENOENT)
                        rc = fail(e->d_name, strerror(errno));
                    continue;
                }
                if (errno == ENOENT) continue;
                rc = fail(e->d_name, strerror(errno));
                break;
            }
            rc = empty_dir(cfd, depth + 1);
            close(cfd);
            if (rc == 0 &&
                unlinkat(dfd, e->d_name, AT_REMOVEDIR) < 0 &&
                errno != ENOENT)
                rc = fail(e->d_name, strerror(errno));
        } else {
            /* ملف أو رابط أو أي نوع تاني: امسح الاسم نفسه بس */
            if (unlinkat(dfd, e->d_name, 0) < 0 && errno != ENOENT)
                rc = fail(e->d_name, strerror(errno));
        }
    }
    closedir(d);
    return rc;
}

/* حذف المكوّن الأخير name من مجلد أب مفتوح dfd. */
static int delete_final(int dfd, const char *name)
{
    struct stat st;
    if (fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
        if (errno == ENOENT) return 0;      /* مش موجود — نضيف */
        return fail(name, strerror(errno));
    }
    if (!S_ISDIR(st.st_mode)) {
        /* ملف أو رابط: امسح الاسم نفسه، الهدف عمره ما بيتبع */
        if (unlinkat(dfd, name, 0) < 0 && errno != ENOENT)
            return fail(name, strerror(errno));
        return 0;
    }
    int cfd = openat(dfd, name,
                     O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (cfd < 0) {
        if (errno == ELOOP) {   /* اتبدّل لرابط بين الفحص والفتح */
            if (unlinkat(dfd, name, 0) < 0 && errno != ENOENT)
                return fail(name, strerror(errno));
            return 0;
        }
        if (errno == ENOENT) return 0;
        return fail(name, strerror(errno));
    }
    int rc = empty_dir(cfd, 1);
    close(cfd);
    if (rc == 0 && unlinkat(dfd, name, AT_REMOVEDIR) < 0 && errno != ENOENT)
        rc = fail(name, strerror(errno));
    return rc;
}

/* بناء مكوّنات مسار هدف رابط مطلق نسبةً للجذر: بيرجع 0 وبيملا out
 * لو الهدف هو الجذر نفسه أو تحته، و-1 لو برّه.
 * v80.3.5: المكوّنات بتتطبّع بمكدّس قبل ما ترجع ('.' بتتشال،
 * و'..' بترجّع خطوة، و'..' على مكدّس فاضي = الهدف بيطلع فوق
 * الجذر = -1 رفض). قبل الإصلاح كانت المكوّنات بترجع حرفيًا
 * فـ ROOT/../outside كان بيعدّي وبيوصل '..' للاجتياز. */
static int abs_target_comps(const char *target, struct comps *out)
{
    size_t rl = strlen(g_root_abs);
    if (strcmp(target, g_root_abs) == 0) { out->buf = NULL; out->n = 0; return 0; }
    if (strncmp(target, g_root_abs, rl) != 0 || target[rl] != '/') return -1;
    struct comps tmp;
    if (split_comps(target + rl, &tmp) < 0) return -1;
    int n = 0;
    for (int k = 0; k < tmp.n; k++) {
        const char *c = tmp.v[k];
        if (strcmp(c, ".") == 0) continue;
        if (strcmp(c, "..") == 0) {
            if (n <= 0) { free_comps(&tmp); return -1; }
            n--;
            continue;
        }
        tmp.v[n++] = tmp.v[k];
    }
    tmp.n = n;
    *out = tmp;
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 4) {
        fprintf(stderr, "فشل حذف: استخدام rtclean <ROOT> <PREFIX> <PATH>\n");
        return 3;
    }
    const char *root = argv[1];
    const char *prefix = argv[2];
    const char *path = argv[3];

    if (root[0] != '/') return reject(root, "جذر الإخراج لازم مسار مطلق");
    if (path[0] == '/') return reject(path, "مسار مطلق");
    if (path[0] == '\0') return reject(path, "مسار فاضي");

    /* تطبيع نص الجذر (شيل شرطات أخيرة) لمقارنات أهداف الروابط */
    static char rootbuf[PATH_MAX];
    snprintf(rootbuf, sizeof(rootbuf), "%s", root);
    size_t rl = strlen(rootbuf);
    while (rl > 1 && rootbuf[rl - 1] == '/') rootbuf[--rl] = '\0';
    g_root_abs = rootbuf;

    int rootfd = open(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (rootfd < 0) return fail(root, strerror(errno));

    /* المكدّس المعجمي: مكوّنات PREFIX الأول وبعدها مكوّنات PATH.
     * '.' غير الأخيرة بتتخطى، و'..' غير الأخيرة بترجع خطوة (من غير
     * ما تنزل تحت قاعدة المكدّس = الجذر)، و'.'/'..' أخيرة = رفض
     * (نفس عقد v80.3.2/3: basename ممنوع يكون . أو ..). */
    struct comps pre, rel;
    if (split_comps(prefix, &pre) < 0) {
        close(rootfd);
        return fail(path, "عدد مكوّنات أكبر من الحد");
    }
    if (split_comps(path, &rel) < 0) {
        free_comps(&pre);
        close(rootfd);
        return fail(path, "عدد مكوّنات أكبر من الحد");
    }
    if (rel.n == 0) { free_comps(&pre); free_comps(&rel); close(rootfd);
                      return reject(path, "المسار هو الجذر نفسه"); }
    const char *last = rel.v[rel.n - 1];
    if (strcmp(last, ".") == 0 || strcmp(last, "..") == 0) {
        free_comps(&pre); free_comps(&rel); close(rootfd);
        return reject(path, "الاسم الأخير . أو ..");
    }
    char *stack[MAXCOMP];
    int nstack = 0;
    /* v80.3.5: مكوّنات PREFIX بتعدّي على نفس انضباط المكدّس
     * ('.' بتتخطى، و'..' بترجّع خطوة وبتترفض لو طلعت فوق الجذر)
     * — كانت بتتدفع حرفيًا فـ PREFIX فيها '..' كانت بتوصل
     * للاجتياز وبتفتح أب الجذر. */
    for (int i = 0; i < pre.n; i++) {
        const char *c = pre.v[i];
        if (strcmp(c, ".") == 0) continue;
        if (strcmp(c, "..") == 0) {
            if (nstack <= 0) {
                free_comps(&pre); free_comps(&rel); close(rootfd);
                return reject(path, ".. في PREFIX بيطلع برّه جذر الإخراج");
            }
            nstack--;
            continue;
        }
        if (nstack >= MAXCOMP) {
            free_comps(&pre); free_comps(&rel); close(rootfd);
            return fail(path, "عدد مكوّنات أكبر من الحد");
        }
        stack[nstack++] = pre.v[i];
    }
    for (int i = 0; i < rel.n; i++) {
        const char *c = rel.v[i];
        int is_last = (i == rel.n - 1);
        if (strcmp(c, ".") == 0) continue;
        if (strcmp(c, "..") == 0) {
            (void)is_last;   /* '..' الأخيرة مرفوضة قبل الحلقة دي */
            if (nstack <= 0) {
                free_comps(&pre); free_comps(&rel); close(rootfd);
                return reject(path, ".. بيطلع برّه جذر الإخراج");
            }
            nstack--;
            continue;
        }
        if (nstack >= MAXCOMP) {
            free_comps(&pre); free_comps(&rel); close(rootfd);
            return fail(path, "عدد مكوّنات أكبر من الحد");
        }
        stack[nstack++] = rel.v[i];
    }
    if (nstack == 0) {
        free_comps(&pre); free_comps(&rel); close(rootfd);
        return reject(path, "المسار هو الجذر نفسه");
    }

    /* الاجتياز: pcs[0..npc-1] هي المكوّنات من الجذر للهدف، وframes
     * موصّلات المجلدات المفتوحة على طول الطريق (frames[0] = الجذر).
     * أي رابط وسيط بيتحلّ وبيتعاد الاجتياز من المرساة (عدد محدود). */
    char *pcs[MAXCOMP];
    int npc = nstack;
    for (int i = 0; i < npc; i++) pcs[i] = stack[i];

    int rc = 0, resolutions = 0, restarts = 0;
    struct comps pool[MAXLINK + 1];
    int npool = 0;
    int frames[MAXDEPTH + 2];
    for (;;) {
        int nf = 0;
        frames[nf++] = rootfd;
        int i = 0, restart = 0;
        rc = 0;
        while (i < npc - 1) {
            const char *c = pcs[i];
            /* v80.3.5: دفاع إضافي — كل مصادر pcs بقت مطبّعة
             * (المكدّس الأولي + abs_target_comps + الحلّ النسبي)،
             * ولو مكوّن '.'/'..' وصل هنا من أي مصدر مستقبلي
             * بيترفض قبل ما يعدّي على openat. */
            if (strcmp(c, ".") == 0 || strcmp(c, "..") == 0) {
                rc = reject(c, "مكوّن . أو .. وصل للاجتياز");
                goto done;
            }
            int curfd = frames[nf - 1];
            struct stat st;
            if (fstatat(curfd, c, &st, AT_SYMLINK_NOFOLLOW) < 0) {
                if (errno == ENOENT) { rc = 0; goto done; }  /* أب مش موجود: مفيش حاجة تحت */
                rc = fail(c, strerror(errno)); goto done;
            }
            if (S_ISLNK(st.st_mode)) {
                /* حلّ الرابط نصيًا وإعادة الاجتياز من المرساة */
                char tbuf[PATH_MAX];
                ssize_t tl = readlinkat(curfd, c, tbuf, sizeof(tbuf) - 1);
                if (tl < 0) { rc = fail(c, strerror(errno)); goto done; }
                tbuf[tl] = '\0';
                if (++resolutions > MAXLINK) {
                    rc = reject(c, "سلسلة روابط أطول من الحد");
                    goto done;
                }
                struct comps tc;
                char *newpcs[MAXCOMP];
                int nnew = 0;
                if (tbuf[0] == '/') {
                    if (abs_target_comps(tbuf, &tc) < 0) {
                        rc = reject(c, "رابط وسيط بيودّي برّه جذر الإخراج");
                        goto done;
                    }
                    for (int k = 0; k < tc.n; k++) newpcs[nnew++] = tc.v[k];
                } else {
                    if (split_comps(tbuf, &tc) < 0) {
                        rc = fail(c, "هدف رابط طويل");
                        goto done;
                    }
                    /* النسبي بيتحلّ على مكوّنات أب الرابط pcs[0..i-1]
                     * (v80.3.5: pcs ثابتًا خالية من '.'/'..' — كل
                     * مصادرها مطبّعة: المكدّس الأولي، وabs_target_comps
                     * بعد التطبيع، والحلّ النسبي نفسه ما بيدفعش
                     * '.'/'..' أبدًا — فمفيش '..' محقونة من استبدال
                     * مطلق سابق تقدر تتسرّب من هنا) */
                    for (int k = 0; k < i; k++) newpcs[nnew++] = pcs[k];
                    for (int k = 0; k < tc.n; k++) {
                        const char *t = tc.v[k];
                        if (strcmp(t, ".") == 0) continue;
                        if (strcmp(t, "..") == 0) {
                            if (nnew <= 0) {
                                free_comps(&tc);
                                rc = reject(c, "رابط وسيط بيودّي برّه جذر الإخراج");
                                goto done;
                            }
                            nnew--;
                            continue;
                        }
                        if (nnew >= MAXCOMP) {
                            free_comps(&tc);
                            rc = fail(c, "عدد مكوّنات أكبر من الحد");
                            goto done;
                        }
                        newpcs[nnew++] = tc.v[k];
                    }
                }
                for (int k = i + 1; k < npc; k++) {
                    if (nnew >= MAXCOMP) {
                        free_comps(&tc);
                        rc = fail(c, "عدد مكوّنات أكبر من الحد");
                        goto done;
                    }
                    newpcs[nnew++] = pcs[k];
                }
                /* tc.buf بيفضل عايش في الـ pool لحد آخر العملية
                 * (newpcs بتشاور عليه) وبيتحرر في النهاية */
                if (npool <= MAXLINK) pool[npool++] = tc;
                for (int k = 0; k < nnew; k++) pcs[k] = newpcs[k];
                npc = nnew;
                if (npc == 0) { rc = reject(path, "المسار هو الجذر نفسه"); goto done; }
                restart = 1;
                break;
            }
            if (!S_ISDIR(st.st_mode)) {
                /* أب ملف عادي أو نوع تاني: رفض صريح (نقطة v80.3.3 العمياء) */
                rc = reject(c, "المكوّن الأب مش مجلد");
                goto done;
            }
            int cfd = openat(curfd, c,
                             O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (cfd < 0) {
                if (errno == ELOOP) {
                    /* اتبدّل لرابط بين الفحص والفتح: كمّل كأنه رابط —
                     * إعادة المحاولة هتفحصه من الأول كمكوّن رابط */
                    restart = 1;
                    break;
                }
                if (errno == ENOENT) { rc = 0; goto done; }
                rc = fail(c, strerror(errno));
                goto done;
            }
            if (nf > MAXDEPTH) { close(cfd); rc = fail(c, "تجاوز حد العمق"); goto done; }
            frames[nf++] = cfd;
            i++;
        }
        if (restart) {
            for (int k = 1; k < nf; k++) close(frames[k]);
            if (++restarts > 1000) {
                /* تبديل مستمر تحت الاجتياز: فشل آمن بدل دوران أبدي —
                 * مفيش أي حذف حصل برّه الموصّلات المتحقق منها */
                rc = fail(path, "سباق تبديل مكوّنات مستمر أثناء التنظيف");
                break;
            }
            continue;
        }
        if (rc == 0) {
            /* v80.3.5: نفس حارس '.'/'..' على المكوّن الأخير */
            if (strcmp(pcs[npc - 1], ".") == 0 ||
                strcmp(pcs[npc - 1], "..") == 0)
                rc = reject(pcs[npc - 1], "مكوّن . أو .. وصل للاجتياز");
            else
                rc = delete_final(frames[nf - 1], pcs[npc - 1]);
        }
        for (int k = 1; k < nf; k++) close(frames[k]);
        break;
    done:
        for (int k = 1; k < nf; k++) close(frames[k]);
        break;
    }

    close(rootfd);
    for (int k = 0; k < npool; k++) free_comps(&pool[k]);
    free_comps(&pre);
    free_comps(&rel);
    return rc;
}
