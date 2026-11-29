# -*- coding: utf-8 -*-
"""
Smart Cleaner - منظف البارتشن الذكي (أوفلاين)
- اختار البارتشن، يعرض كل الملفات مترتبة بالحجم (الأكبر أولاً)
- لكل ملف: هل حذفه آمن ولا يأثر على ثبات الويندوز؟
- محرك قواعد ذكي أوفلاين + (اختياري) ذكاء اصطناعي محلي عن طريق Ollama
- الحذف افتراضياً لسلة المحذوفات، والملفات الخطرة محظورة تماماً
"""
import os, sys, ctypes, threading, json, string, subprocess, re
import urllib.request
import tkinter as tk
from tkinter import ttk, messagebox

# ───────────────────────── مستويات الأمان ─────────────────────────
SAFE, CAUTION, DANGER = "safe", "caution", "danger"
LABEL = {SAFE: "✔ آمن للحذف", CAUTION: "⚠ انتبه", DANGER: "✖ خطر - ممنوع"}
EFFECT = {
    SAFE: "لا يؤثر على ثبات الويندوز",
    CAUTION: "غالباً لا يؤثر على الويندوز، لكن ممكن يأثر على برنامج أو بياناتك",
    DANGER: "ممكن يبوّظ الويندوز - البرنامج بيمنع حذفه",
}

# مجلدات/ملفات آمنة (بتتفحص الأول)
SAFE_DIRS = [
    ("\\windows\\temp\\", "ملفات مؤقتة للنظام، ويندوز بيعيد إنشاءها"),
    ("\\appdata\\local\\temp\\", "ملفات مؤقتة للمستخدم"),
    ("\\windows\\prefetch\\", "كاش تسريع تشغيل البرامج، بيتبني تاني تلقائياً"),
    ("\\windows\\softwaredistribution\\download\\", "ملفات تحديثات متحملة قبل كده"),
    ("\\windows\\logs\\", "سجلات النظام"),
    ("\\windows\\system32\\logfiles\\", "سجلات النظام"),
    ("\\windows\\minidump\\", "ملفات تقارير الانهيار"),
    ("\\programdata\\microsoft\\windows\\wer\\", "تقارير أخطاء ويندوز"),
    ("\\microsoft\\windows\\inetcache\\", "كاش الإنترنت"),
    ("\\microsoft\\windows\\deliveryoptimization\\cache\\", "كاش تحسين توصيل التحديثات"),
    ("\\temporary internet files\\", "كاش الإنترنت"),
    ("\\$recycle.bin\\", "سلة المحذوفات"),
    ("\\$windows.~bt\\", "ملفات تثبيت ترقية ويندوز قديمة"),
    ("\\$windows.~ws\\", "ملفات تثبيت ترقية ويندوز قديمة"),
    ("\\windows.old\\", "نسخة ويندوز قديمة - حذفها يلغي إمكانية الرجوع للإصدار السابق (قد يحتاج صلاحيات خاصة)"),
    ("\\code cache\\", "كاش متصفح/برنامج"),
    ("\\gpucache\\", "كاش كارت الشاشة للمتصفح"),
    ("\\shadercache\\", "كاش شيدر بيتبني تاني"),
    ("\\cache2\\", "كاش فايرفوكس"),
    ("\\user data\\default\\cache\\", "كاش المتصفح"),
    ("\\cache\\cache_data\\", "كاش المتصفح"),
    ("\\crashpad\\", "تقارير انهيار البرامج"),
    ("\\__pycache__\\", "كاش بايثون"),
    ("\\npm-cache\\", "كاش npm"),
    ("\\pip\\cache\\", "كاش pip"),
]
SAFE_NAMES = {"memory.dmp": "ملف تفريغ الذاكرة بعد انهيار النظام"}
SAFE_EXT = {
    ".tmp": "ملف مؤقت", ".temp": "ملف مؤقت", ".dmp": "ملف تفريغ أخطاء",
    ".chk": "جزء ملف من فحص القرص", ".etl": "سجل تتبع", ".log": "ملف سجل (Log)",
}

# أماكن حساسة جداً
DANGER_DIRS = [
    ("\\windows\\system32\\", "ملفات النظام الأساسية"),
    ("\\windows\\syswow64\\", "ملفات النظام الأساسية"),
    ("\\windows\\winsxs\\", "مخزن مكونات ويندوز - حذفه يكسر التحديثات والنظام"),
    ("\\windows\\servicing\\", "خدمة تحديث ويندوز"),
    ("\\windows\\assembly\\", "مكونات .NET للنظام"),
    ("\\windows\\boot\\", "ملفات الإقلاع"),
    ("\\windows\\fonts\\", "خطوط النظام"),
    ("\\windows\\installer\\", "كاش المثبّت - حذفه يمنع إصلاح/إزالة البرامج"),
    ("\\system volume information\\", "نقاط الاستعادة (تُدار من حماية النظام)"),
    ("\\recovery\\", "بيئة الاسترداد"),
    ("\\efi\\", "قسم الإقلاع"),
    ("\\program files\\", "برامج مثبتة"),
    ("\\program files (x86)\\", "برامج مثبتة"),
]
DANGER_NAMES = {
    "pagefile.sys": "ملف الذاكرة الافتراضية - يُدار من إعدادات الأداء في ويندوز",
    "swapfile.sys": "ملف تبديل التطبيقات - يُدار من النظام",
    "hiberfil.sys": "ملف السبات - لتقليله نفّذ: powercfg -h off من CMD كمسؤول",
    "bootmgr": "مدير الإقلاع", "bootnxt": "ملف إقلاع", "bcd": "إعدادات الإقلاع",
    "ntuser.dat": "ملف إعدادات حساب المستخدم", "usrclass.dat": "ملف إعدادات حساب المستخدم",
}
USER_EXT = {
    ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".txt", ".jpg", ".jpeg", ".png",
    ".mp3", ".mp4", ".mkv", ".avi", ".mov", ".zip", ".rar", ".7z", ".iso", ".vhd", ".vhdx",
    ".vmdk", ".pst", ".ost", ".bak", ".old", ".sql", ".mdf", ".accdb",
}


def classify(path):
    """يرجّع (المستوى، السبب)"""
    p = path.lower().replace("/", "\\")
    name = p.rsplit("\\", 1)[-1]
    ext = os.path.splitext(name)[1]

    for sub, why in SAFE_DIRS:
        if sub in p:
            return SAFE, why
    if name in SAFE_NAMES:
        return SAFE, SAFE_NAMES[name]
    if name.startswith("thumbcache_") or name.startswith("~$"):
        return SAFE, "كاش مصغرات الصور / ملف مؤقت لـ Office"
    if name.lower() in DANGER_NAMES:
        return DANGER, DANGER_NAMES[name.lower()]
    for sub, why in DANGER_DIRS:
        if sub in p:
            return DANGER, why
    if name.startswith("ntuser.dat"):
        return DANGER, DANGER_NAMES["ntuser.dat"]
    if ext in SAFE_EXT:
        return SAFE, SAFE_EXT[ext]
    if re.match(r"^[a-z]:\\windows\\", p):
        return DANGER, "ملف تابع لمجلد ويندوز"
    if ext in (".exe", ".dll", ".sys", ".msi", ".cab"):
        return CAUTION, "ملف برنامج/تعريف - حذفه ممكن يوقف برنامج"
    if ext in USER_EXT:
        return CAUTION, "ملف شخصي - القرار ليك"
    return CAUTION, "ملف غير معروف - اتأكد قبل الحذف"


# ───────────────────────── أدوات مساعدة ─────────────────────────
def human(n):
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.0f} {u}" if u == "B" else f"{n:.2f} {u}"
        n /= 1024
    return f"{n:.2f} PB"


def list_drives():
    mask = ctypes.windll.kernel32.GetLogicalDrives()
    return [f"{l}:\\" for i, l in enumerate(string.ascii_uppercase) if mask & (1 << i)]


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


class SHFILEOPSTRUCTW(ctypes.Structure):
    _fields_ = [("hwnd", ctypes.c_void_p), ("wFunc", ctypes.c_uint),
                ("pFrom", ctypes.c_wchar_p), ("pTo", ctypes.c_wchar_p),
                ("fFlags", ctypes.c_ushort), ("fAnyOperationsAborted", ctypes.c_int),
                ("hNameMappings", ctypes.c_void_p), ("lpszProgressTitle", ctypes.c_wchar_p)]


def recycle(path):
    op = SHFILEOPSTRUCTW()
    op.wFunc = 3  # FO_DELETE
    op.pFrom = path + "\0"
    op.fFlags = 0x40 | 0x10 | 0x4 | 0x400  # ALLOWUNDO|NOCONFIRM|SILENT|NOERRORUI
    return ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op)) == 0 and not op.fAnyOperationsAborted


def ask_local_ai(model, path, size, level, reason):
    """ذكاء اصطناعي محلي عبر Ollama (localhost فقط - بدون إنترنت)"""
    prompt = (
        "انت خبير ويندوز. رد بالعربي المصري في 4 سطور بالكتير.\n"
        f"الملف: {path}\nالحجم: {human(size)}\n"
        f"تقييم القواعد: {LABEL[level]} - {reason}\n"
        "قولي: ده ملف إيه؟ هل حذفه بيأثر على ثبات الويندوز أو البرامج؟ وإيه نصيحتك؟"
    )
    body = json.dumps({"model": model, "prompt": prompt, "stream": False}).encode()
    req = urllib.request.Request("http://127.0.0.1:11434/api/generate", body,
                                 {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=180) as r:
        return json.loads(r.read().decode("utf-8")).get("response", "").strip()


# ───────────────────────── الواجهة ─────────────────────────
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("منظف البارتشن الذكي")
        self.geometry("1150x700")
        self.option_add("*Font", "Tahoma 10")
        self.files = []          # (size, path)
        self.cache = {}          # path -> (level, reason)
        self.rows = {}           # iid -> (size, path, level, reason)
        self.sort_col, self.sort_rev = "size", True
        self.scanning = False
        self.stop_flag = False
        self.scan_count = 0
        self._build()

    def _build(self):
        top = ttk.Frame(self, padding=8); top.pack(fill="x")
        ttk.Label(top, text="البارتشن:").pack(side="left")
        self.drive = ttk.Combobox(top, values=list_drives(), width=6, state="readonly")
        self.drive.pack(side="left", padx=4)
        if self.drive["values"]:
            self.drive.current(0)
        self.btn_scan = ttk.Button(top, text="🔍 فحص", command=self.start_scan)
        self.btn_scan.pack(side="left", padx=4)
        self.btn_stop = ttk.Button(top, text="⏹ إيقاف", command=lambda: setattr(self, "stop_flag", True))
        self.btn_stop.pack(side="left")
        if not is_admin():
            ttk.Button(top, text="🛡 شغّل كمسؤول", command=self.run_admin).pack(side="right")

        flt = ttk.Frame(self, padding=(8, 0)); flt.pack(fill="x")
        ttk.Label(flt, text="عرض:").pack(side="left")
        self.verdict = ttk.Combobox(flt, state="readonly", width=14,
                                    values=["الكل", "آمن للحذف", "انتبه", "خطر"])
        self.verdict.current(0); self.verdict.pack(side="left", padx=4)
        ttk.Label(flt, text="بحث:").pack(side="left")
        self.q = tk.StringVar(); ttk.Entry(flt, textvariable=self.q, width=22).pack(side="left", padx=4)
        ttk.Label(flt, text="أقل حجم (MB):").pack(side="left")
        self.minmb = tk.StringVar(value="0"); ttk.Entry(flt, textvariable=self.minmb, width=6).pack(side="left", padx=4)
        ttk.Label(flt, text="عدد المعروض:").pack(side="left")
        self.limit = tk.StringVar(value="3000"); ttk.Entry(flt, textvariable=self.limit, width=7).pack(side="left", padx=4)
        ttk.Button(flt, text="تطبيق", command=self.refresh).pack(side="left", padx=4)
        ttk.Button(flt, text="تحديد كل الآمن", command=self.select_safe).pack(side="left", padx=4)

        cols = ("size", "verdict", "effect", "path")
        frame = ttk.Frame(self, padding=8); frame.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(frame, columns=cols, show="headings", selectmode="extended")
        for c, t, w in (("size", "الحجم", 100), ("verdict", "التقييم", 110),
                        ("effect", "التأثير على الويندوز", 300), ("path", "المسار", 600)):
            self.tree.heading(c, text=t, command=lambda c=c: self.sort_by(c))
            self.tree.column(c, width=w, anchor="w")
        sb = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True); sb.pack(side="right", fill="y")
        self.tree.tag_configure(SAFE, foreground="#0a7d2c")
        self.tree.tag_configure(CAUTION, foreground="#b36b00")
        self.tree.tag_configure(DANGER, foreground="#c0182b")
        self.tree.bind("<<TreeviewSelect>>", self.on_select)

        self.info = tk.Text(self, height=4, wrap="word", state="disabled", bg="#f4f4f4")
        self.info.pack(fill="x", padx=8)

        bot = ttk.Frame(self, padding=8); bot.pack(fill="x")
        ttk.Button(bot, text="🗑 حذف المحدد", command=self.delete_selected).pack(side="left")
        self.permanent = tk.BooleanVar(value=False)
        ttk.Checkbutton(bot, text="حذف نهائي (بدون سلة المحذوفات)", variable=self.permanent).pack(side="left", padx=8)
        ttk.Button(bot, text="📂 فتح مكان الملف", command=self.open_loc).pack(side="left", padx=4)
        ttk.Button(bot, text="🤖 تحليل بالذكاء الاصطناعي المحلي", command=self.ai_analyze).pack(side="left", padx=4)
        ttk.Label(bot, text="الموديل:").pack(side="left")
        self.model = tk.StringVar(value="qwen2.5:3b")
        ttk.Entry(bot, textvariable=self.model, width=14).pack(side="left", padx=4)
        self.status = tk.StringVar(value="اختار البارتشن واضغط فحص")
        ttk.Label(self, textvariable=self.status, relief="sunken", anchor="w").pack(fill="x", side="bottom")

    # ── الفحص ──
    def start_scan(self):
        if self.scanning or not self.drive.get():
            return
        self.files, self.cache = [], {}
        self.scanning, self.stop_flag, self.scan_count = True, False, 0
        self.btn_scan.state(["disabled"])
        threading.Thread(target=self._scan, args=(self.drive.get(),), daemon=True).start()
        self.after(300, self._poll)

    def _scan(self, root):
        stack, out = [root], self.files
        while stack and not self.stop_flag:
            d = stack.pop()
            try:
                with os.scandir(d) as it:
                    for e in it:
                        try:
                            if e.is_dir(follow_symlinks=False):
                                if e.stat(follow_symlinks=False).st_file_attributes & 0x400:
                                    continue  # junction / reparse point
                                stack.append(e.path)
                            elif e.is_file(follow_symlinks=False):
                                out.append((e.stat(follow_symlinks=False).st_size, e.path))
                                self.scan_count += 1
                        except OSError:
                            pass
            except OSError:
                pass
        self.scanning = False

    def _poll(self):
        if self.scanning:
            self.status.set(f"جاري الفحص... {self.scan_count:,} ملف")
            self.after(300, self._poll)
        else:
            self.btn_scan.state(["!disabled"])
            self.refresh()

    # ── العرض ──
    def get(self, path):
        if path not in self.cache:
            self.cache[path] = classify(path)
        return self.cache[path]

    def refresh(self):
        try:
            minb = float(self.minmb.get() or 0) * 1024 * 1024
            lim = int(self.limit.get() or 3000)
        except ValueError:
            minb, lim = 0, 3000
        q = self.q.get().strip().lower()
        want = {"الكل": None, "آمن للحذف": SAFE, "انتبه": CAUTION, "خطر": DANGER}[self.verdict.get()]
        keyf = {"size": lambda r: r[0], "path": lambda r: r[1].lower(),
                "verdict": lambda r: ("safe", "caution", "danger").index(self.get(r[1])[0]),
                "effect": lambda r: ("safe", "caution", "danger").index(self.get(r[1])[0])}[self.sort_col]
        data = [r for r in self.files if r[0] >= minb and (not q or q in r[1].lower())]
        data.sort(key=keyf, reverse=self.sort_rev)
        self.tree.delete(*self.tree.get_children()); self.rows.clear()
        shown = 0; safe_total = 0
        for size, path in data:
            lvl, why = self.get(path)
            if want and lvl != want:
                continue
            iid = str(shown)
            self.rows[iid] = (size, path, lvl, why)
            self.tree.insert("", "end", iid=iid, tags=(lvl,),
                             values=(human(size), LABEL[lvl], EFFECT[lvl], path))
            if lvl == SAFE:
                safe_total += size
            shown += 1
            if shown >= lim:
                break
        total = sum(r[0] for r in self.files)
        self.status.set(f"إجمالي {len(self.files):,} ملف ({human(total)}) | معروض {shown:,} | "
                        f"الآمن في المعروض: {human(safe_total)}")

    def sort_by(self, col):
        self.sort_rev = not self.sort_rev if self.sort_col == col else (col == "size")
        self.sort_col = col
        self.refresh()

    def select_safe(self):
        ids = [i for i, r in self.rows.items() if r[2] == SAFE]
        self.tree.selection_set(ids)

    def on_select(self, _=None):
        sel = self.tree.selection()
        if not sel:
            return
        size, path, lvl, why = self.rows[sel[0]]
        tot = sum(self.rows[i][0] for i in sel)
        self.set_info(f"{LABEL[lvl]}  |  {human(size)}\n{path}\nالسبب: {why}\n"
                      f"المحدد: {len(sel)} ملف = {human(tot)}")

    def set_info(self, text):
        self.info.config(state="normal"); self.info.delete("1.0", "end")
        self.info.insert("end", text); self.info.config(state="disabled")

    # ── الإجراءات ──
    def open_loc(self):
        sel = self.tree.selection()
        if sel:
            subprocess.Popen(["explorer", "/select,", self.rows[sel[0]][1]])

    def run_admin(self):
        ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, " ".join(f'"{a}"' for a in sys.argv), None, 1)
        self.destroy()

    def ai_analyze(self):
        sel = self.tree.selection()
        if not sel:
            return messagebox.showinfo("تنبيه", "اختار ملف الأول")
        size, path, lvl, why = self.rows[sel[0]]
        self.set_info("🤖 جاري التحليل بالموديل المحلي...")

        def work():
            try:
                ans = ask_local_ai(self.model.get().strip(), path, size, lvl, why)
                self.after(0, lambda: self.set_info(f"🤖 {ans}\n\n(المنع من الحذف بيعتمد على القواعد حتى لو الموديل قال غير كده)"))
            except Exception:
                self.after(0, lambda: self.set_info(
                    f"{LABEL[lvl]}: {why}\n\nالموديل المحلي مش شغال. نزّل Ollama + موديل مرة واحدة "
                    "(ollama pull qwen2.5:3b) وبعدها يشتغل أوفلاين. محرك القواعد شغال بدونه."))
        threading.Thread(target=work, daemon=True).start()

    def delete_selected(self):
        sel = self.tree.selection()
        if not sel:
            return
        items = [self.rows[i] for i in sel]
        blocked = [r for r in items if classify(r[1])[0] == DANGER]
        items = [r for r in items if classify(r[1])[0] != DANGER]
        cautions = sum(1 for r in items if r[2] == CAUTION)
        if not items:
            return messagebox.showwarning("ممنوع", "كل الملفات المحددة خطرة على الويندوز، مش هتتمسح.")
        msg = f"هتمسح {len(items)} ملف بحجم {human(sum(r[0] for r in items))}."
        if blocked:
            msg += f"\n({len(blocked)} ملف خطر اتستبعدوا)"
        if cautions:
            msg += f"\n⚠ فيهم {cautions} ملف تقييمه 'انتبه' - راجعهم."
        msg += "\n\n" + ("الحذف نهائي ومفيش رجوع!" if self.permanent.get() else
                         "هيتنقلوا لسلة المحذوفات (الملفات الأكبر من سعة السلة بتتمسح نهائي).")
        if not messagebox.askyesno("تأكيد الحذف", msg + "\n\nتكمّل؟"):
            return
        ok = fail = freed = 0
        for size, path, _, _ in items:
            try:
                if self.permanent.get():
                    os.remove(path); done = True
                else:
                    done = recycle(path)
                if done:
                    ok += 1; freed += size
                    self.files = [f for f in self.files if f[1] != path]
                else:
                    fail += 1
            except OSError:
                fail += 1
        self.refresh()
        messagebox.showinfo("تم", f"اتمسح {ok} ملف ({human(freed)})\nفشل {fail} (غالباً مفتوح أو محتاج صلاحيات مسؤول)")


if __name__ == "__main__":
    if os.name != "nt":
        print("البرنامج ده للويندوز فقط.")
        sys.exit(1)
    App().mainloop()
