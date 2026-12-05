# -*- coding: utf-8 -*-
"""
IP Threat Analyzer
- Windows/Linux/macOS üçün Tkinter qrafik interfeysi
- Log fayllarından IP ünvanlarının və uğursuz girişlərin aşkarlanması
- VirusTotal IP reputation yoxlaması (API açarı tələb olunur)
- Risk balı və PDF hesabatı

İşə salmaq: python main.py
PDF üçün: pip install -r requirements.txt
"""

import ipaddress
import json
import os
import re
import threading
import urllib.error
import urllib.request
from collections import defaultdict
from datetime import datetime
from pathlib import Path
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

APP_TITLE = "IP Threat Analyzer"
DEFAULT_THRESHOLD = 5
VT_URL = "https://www.virustotal.com/api/v3/ip_addresses/{}"

# Log sətrində IPv4/IPv6 tapmaq üçün sadə nümunə.
IP_PATTERN = re.compile(
    r"(?<![0-9A-Fa-f:.])(?:"
    r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}"
    r"|[0-9A-Fa-f:]{2,39}"
    r")(?![0-9A-Fa-f:.])"
)

FAILED_WORDS = (
    "failed", "failure", "invalid", "denied", "unauthorized",
    "authentication error", "login error", "wrong password",
    "uğursuz", "xəta", "ugursuz"
)


def extract_ips(line):
    """Sətirdəki etibarlı IPv4/IPv6 ünvanlarını qaytarır."""
    found = []
    for candidate in IP_PATTERN.findall(line):
        candidate = candidate.strip("[](),;")
        try:
            ip = ipaddress.ip_address(candidate)
            normalized = str(ip)
            if normalized not in found:
                found.append(normalized)
        except ValueError:
            continue
    return found


def is_failed_login(line):
    lower = line.lower()
    return any(word in lower for word in FAILED_WORDS)


def is_public_ip(ip_text):
    try:
        ip = ipaddress.ip_address(ip_text)
        return ip.is_global
    except ValueError:
        return False


def analyze_log(path):
    """Log faylını oxuyur; hər IP üçün ümumi və uğursuz hadisələri sayır."""
    stats = defaultdict(lambda: {"total": 0, "failed": 0, "examples": []})
    total_lines = 0
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            total_lines += 1
            ips = extract_ips(line)
            failed = is_failed_login(line)
            for ip in ips:
                stats[ip]["total"] += 1
                if failed:
                    stats[ip]["failed"] += 1
                if len(stats[ip]["examples"]) < 3:
                    stats[ip]["examples"].append(line.strip()[:220])
    return stats, total_lines


def query_virustotal(ip_text, api_key, timeout=15):
    """VirusTotal API v3-dən IP reputasiyası alır."""
    if not api_key.strip():
        raise ValueError("VirusTotal API açarı daxil edilməyib.")
    if not is_public_ip(ip_text):
        raise ValueError("Private və ya public olmayan IP VirusTotal-da yoxlanılmır.")

    url = VT_URL.format(ip_text)
    request = urllib.request.Request(
        url,
        headers={"x-apikey": api_key.strip(), "Accept": "application/json"},
        method="GET"
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 401:
            raise RuntimeError("API açarı yanlışdır və ya etibarsızdır (HTTP 401).")
        if exc.code == 403:
            raise RuntimeError("API sorğusuna icazə yoxdur (HTTP 403).")
        if exc.code == 404:
            raise RuntimeError("VirusTotal bu IP üçün məlumat tapmadı (HTTP 404).")
        if exc.code == 429:
            raise RuntimeError("VirusTotal sorğu limiti aşılıb (HTTP 429). Bir qədər sonra yenidən yoxlayın.")
        raise RuntimeError(f"VirusTotal HTTP xətası: {exc.code}")
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Şəbəkə xətası: {exc.reason}")

    data = payload.get("data", {}).get("attributes", {})
    stats = data.get("last_analysis_stats", {}) or {}
    return {
        "malicious": int(stats.get("malicious", 0) or 0),
        "suspicious": int(stats.get("suspicious", 0) or 0),
        "harmless": int(stats.get("harmless", 0) or 0),
        "undetected": int(stats.get("undetected", 0) or 0),
        "country": data.get("country", "Məlum deyil"),
        "owner": data.get("as_owner", "Məlum deyil"),
        "reputation": data.get("reputation", "Məlum deyil"),
        "source": "VirusTotal"
    }


def calculate_risk(failed_count, vt_data=None, threshold=DEFAULT_THRESHOLD):
    """Laboratoriya üçün nümunəvi risk modeli; rəsmi standart deyil."""
    score = 0
    reasons = []

    if failed_count >= threshold * 2:
        score += 40
        reasons.append(f"Çoxsaylı uğursuz giriş ({failed_count})")
    elif failed_count >= threshold:
        score += 30
        reasons.append(f"{failed_count} uğursuz giriş cəhdi")

    if vt_data:
        malicious = vt_data.get("malicious", 0)
        suspicious = vt_data.get("suspicious", 0)
        if malicious > 0:
            score += 50
            reasons.append(f"VirusTotal: {malicious} mühərrik zərərli aşkarlayıb")
        elif suspicious > 0:
            score += 25
            reasons.append(f"VirusTotal: {suspicious} mühərrik şübhəli qeyd edib")

    score = min(score, 100)
    if score >= 60:
        level = "YÜKSƏK"
    elif score >= 30:
        level = "ORTA"
    else:
        level = "AŞAĞI"

    if not reasons:
        reasons.append("Mövcud meyarlara əsasən ciddi şübhəli fəaliyyət aşkarlanmadı")
    return score, level, reasons


def create_pdf_report(results, source_file, total_lines, output_path):
    """PDF hesabatı yaradır. Azərbaycan hərfləri üçün uyğun şrift axtarır."""
    try:
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_CENTER
        from reportlab.lib.pagesizes import A4, landscape
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import mm
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
        from reportlab.platypus import (
            SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
            PageBreak, KeepTogether
        )
    except ImportError:
        raise RuntimeError("PDF yaratmaq üçün əvvəlcə 'pip install -r requirements.txt' əmrini icra edin.")

    font_candidates = [
        r"C:\Windows\Fonts\arial.ttf",
        r"C:\Windows\Fonts\Arial.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf",
        "/Library/Fonts/Arial.ttf",
    ]
    bold_candidates = [
        r"C:\Windows\Fonts\arialbd.ttf",
        r"C:\Windows\Fonts\Arial Bold.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/liberation2/LiberationSans-Bold.ttf",
        "/Library/Fonts/Arial Bold.ttf",
    ]

    regular = "Helvetica"
    bold = "Helvetica-Bold"
    for candidate in font_candidates:
        if os.path.isfile(candidate):
            pdfmetrics.registerFont(TTFont("IPTA", candidate))
            regular = "IPTA"
            break
    for candidate in bold_candidates:
        if os.path.isfile(candidate):
            pdfmetrics.registerFont(TTFont("IPTABold", candidate))
            bold = "IPTABold"
            break

    doc = SimpleDocTemplate(
        str(output_path), pagesize=landscape(A4),
        rightMargin=15*mm, leftMargin=15*mm,
        topMargin=14*mm, bottomMargin=14*mm
    )
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="AZTitle", parent=styles["Title"], fontName=bold,
        fontSize=19, leading=24, alignment=TA_CENTER, textColor=colors.HexColor("#16324F")
    ))
    styles.add(ParagraphStyle(
        name="AZBody", parent=styles["BodyText"], fontName=regular,
        fontSize=8.5, leading=12
    ))
    styles.add(ParagraphStyle(
        name="AZSmall", parent=styles["BodyText"], fontName=regular,
        fontSize=7, leading=9
    ))
    styles.add(ParagraphStyle(
        name="AZHeading", parent=styles["Heading2"], fontName=bold,
        fontSize=12, leading=15, textColor=colors.HexColor("#16324F")
    ))

    story = []
    story.append(Paragraph("IP THREAT ANALYZER", styles["AZTitle"]))
    story.append(Paragraph("Şübhəli IP ünvanlarının aşkarlanması və risk analizi hesabatı", styles["Heading3"]))
    story.append(Spacer(1, 5*mm))
    story.append(Paragraph(f"<b>Hesabat tarixi:</b> {datetime.now().strftime('%d.%m.%Y %H:%M:%S')}", styles["AZBody"]))
    story.append(Paragraph(f"<b>Mənbə fayl:</b> {Path(source_file).name}", styles["AZBody"]))
    story.append(Paragraph(f"<b>Emal edilmiş sətirlərin sayı:</b> {total_lines}", styles["AZBody"]))
    story.append(Paragraph(f"<b>Aşkarlanmış unikal IP sayı:</b> {len(results)}", styles["AZBody"]))
    story.append(Spacer(1, 5*mm))

    high = sum(1 for r in results if r["level"] == "YÜKSƏK")
    medium = sum(1 for r in results if r["level"] == "ORTA")
    low = sum(1 for r in results if r["level"] == "AŞAĞI")
    summary = [
        ["Yüksək risk", "Orta risk", "Aşağı risk"],
        [str(high), str(medium), str(low)]
    ]
    t = Table(summary, colWidths=[55*mm]*3)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#16324F")),
        ("TEXTCOLOR", (0,0), (-1,0), colors.white),
        ("FONTNAME", (0,0), (-1,-1), bold),
        ("ALIGN", (0,0), (-1,-1), "CENTER"),
        ("GRID", (0,0), (-1,-1), 0.5, colors.grey),
        ("FONTSIZE", (0,0), (-1,-1), 9),
        ("TOPPADDING", (0,0), (-1,-1), 7),
        ("BOTTOMPADDING", (0,0), (-1,-1), 7),
    ]))
    story.append(t)
    story.append(Spacer(1, 6*mm))
    story.append(Paragraph("IP ünvanları üzrə nəticələr", styles["AZHeading"]))

    table_data = [[
        "IP ünvanı", "Tip", "Ümumi", "Uğursuz", "Risk balı",
        "Risk", "VT zərərli", "VT şübhəli", "Ölkə / AS sahibi"
    ]]
    for r in sorted(results, key=lambda x: x["score"], reverse=True):
        vt = r.get("vt") or {}
        owner = (str(vt.get("owner", ""))[:35] or "—")
        country = str(vt.get("country", "—"))
        location = f"{country} / {owner}"
        table_data.append([
            r["ip"], r["ip_type"], str(r["total"]), str(r["failed"]),
            str(r["score"]), r["level"],
            str(vt.get("malicious", "—")), str(vt.get("suspicious", "—")),
            Paragraph(location.replace("&", "&amp;"), styles["AZSmall"])
        ])

    data_table = Table(
        table_data,
        colWidths=[32*mm, 17*mm, 15*mm, 17*mm, 17*mm, 18*mm, 18*mm, 18*mm, 48*mm],
        repeatRows=1
    )
    data_table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#16324F")),
        ("TEXTCOLOR", (0,0), (-1,0), colors.white),
        ("FONTNAME", (0,0), (-1,0), bold),
        ("FONTNAME", (0,1), (-1,-1), regular),
        ("FONTSIZE", (0,0), (-1,-1), 7),
        ("GRID", (0,0), (-1,-1), 0.35, colors.HexColor("#AAB7C4")),
        ("VALIGN", (0,0), (-1,-1), "MIDDLE"),
        ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.white, colors.HexColor("#F1F5F9")]),
        ("TOPPADDING", (0,0), (-1,-1), 5),
        ("BOTTOMPADDING", (0,0), (-1,-1), 5),
    ]))
    story.append(data_table)
    story.append(Spacer(1, 5*mm))
    story.append(Paragraph("Metodologiya və məhdudiyyətlər", styles["AZHeading"]))
    story.append(Paragraph(
        "Risk balı bu tədris layihəsi üçün hazırlanmış nümunəvi qaydalar əsasında hesablanır; "
        "rəsmi standart və ya avtomatik hücum təsdiqi deyil. Uğursuz giriş sayı təkbaşına hücum sübutu "
        "sayılmır. VirusTotal nəticələri yalnız API sorğusu uğurla tamamlandıqda göstərilir. "
        "Private IP ünvanları ictimai reputasiya xidmətində yoxlanılmır. IP geolokasiyası dəqiq fiziki "
        "ünvanı müəyyən etmir. Nəticələr təhlükəsizlik analitiki tərəfindən əlavə araşdırılmalıdır.",
        styles["AZBody"]
    ))
    doc.build(story)


class IPThreatAnalyzerApp:
    def __init__(self, root):
        self.root = root
        self.root.title(APP_TITLE)
        self.root.geometry("1180x720")
        self.root.minsize(940, 600)
        self.root.configure(bg="#F3F6FA")

        self.log_path = None
        self.raw_stats = {}
        self.results = []
        self.total_lines = 0
        self.busy = False

        self._style()
        self._build_ui()
        self._load_sample_if_present()

    def _style(self):
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("Treeview", rowheight=27, font=("Segoe UI", 9))
        style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"))
        style.configure("TButton", font=("Segoe UI", 9), padding=7)
        style.configure("Header.TLabel", font=("Segoe UI", 19, "bold"), foreground="#16324F")
        style.configure("Sub.TLabel", font=("Segoe UI", 9), foreground="#526477")
        style.configure("TLabelframe.Label", font=("Segoe UI", 9, "bold"))

    def _build_ui(self):
        outer = ttk.Frame(self.root, padding=16)
        outer.pack(fill="both", expand=True)

        header = ttk.Frame(outer)
        header.pack(fill="x", pady=(0, 12))
        ttk.Label(header, text="IP Threat Analyzer", style="Header.TLabel").pack(anchor="w")
        ttk.Label(
            header,
            text="Log analizi  •  VirusTotal reputasiyası  •  Risk qiymətləndirilməsi  •  PDF hesabatı",
            style="Sub.TLabel"
        ).pack(anchor="w", pady=(3, 0))

        controls = ttk.LabelFrame(outer, text="Analiz parametrləri", padding=10)
        controls.pack(fill="x", pady=(0, 10))

        row1 = ttk.Frame(controls)
        row1.pack(fill="x")
        self.file_label = ttk.Label(row1, text="Log faylı seçilməyib", width=58)
        self.file_label.pack(side="left", padx=(0, 8))
        ttk.Button(row1, text="Log faylı seç", command=self.choose_file).pack(side="left")
        ttk.Button(row1, text="Nümunə logu yüklə", command=self.load_sample).pack(side="left", padx=6)
        ttk.Button(row1, text="Analizi başlat", command=self.start_analysis).pack(side="left", padx=6)

        row2 = ttk.Frame(controls)
        row2.pack(fill="x", pady=(10, 0))
        ttk.Label(row2, text="VirusTotal API açarı:").pack(side="left")
        self.api_entry = ttk.Entry(row2, show="*", width=38)
        self.api_entry.pack(side="left", padx=7)
        ttk.Label(row2, text="Uğursuz giriş həddi:").pack(side="left", padx=(18, 4))
        self.threshold_var = tk.StringVar(value=str(DEFAULT_THRESHOLD))
        ttk.Entry(row2, textvariable=self.threshold_var, width=5).pack(side="left")
        ttk.Button(row2, text="VirusTotal yoxlaması", command=self.start_vt_check).pack(side="left", padx=10)
        ttk.Button(row2, text="PDF hesabatı yarat", command=self.export_pdf).pack(side="left")

        note = ttk.Label(
            controls,
            text="Qeyd: VirusTotal yoxlaması üçün şəxsi API açarı lazımdır. Açar yalnız sorğu göndərmək üçün istifadə olunur və fayla yazılmır.",
            style="Sub.TLabel"
        )
        note.pack(anchor="w", pady=(8, 0))

        summary = ttk.Frame(outer)
        summary.pack(fill="x", pady=(0, 10))
        self.stat_total = self._stat_card(summary, "Unikal IP", "0")
        self.stat_high = self._stat_card(summary, "Yüksək risk", "0")
        self.stat_medium = self._stat_card(summary, "Orta risk", "0")
        self.stat_low = self._stat_card(summary, "Aşağı risk", "0")

        table_frame = ttk.LabelFrame(outer, text="Analiz nəticələri", padding=8)
        table_frame.pack(fill="both", expand=True)
        columns = ("ip", "type", "total", "failed", "score", "level", "vt_mal", "vt_susp", "country")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings")
        headings = {
            "ip": "IP ünvanı", "type": "Tip", "total": "Ümumi hadisə",
            "failed": "Uğursuz giriş", "score": "Risk balı", "level": "Risk",
            "vt_mal": "VT zərərli", "vt_susp": "VT şübhəli", "country": "Ölkə / AS sahibi"
        }
        widths = {"ip": 150, "type": 75, "total": 100, "failed": 110, "score": 80,
                  "level": 90, "vt_mal": 90, "vt_susp": 90, "country": 220}
        for col in columns:
            self.tree.heading(col, text=headings[col])
            self.tree.column(col, width=widths[col], anchor="center")
        yscroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        xscroll = ttk.Scrollbar(table_frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        yscroll.grid(row=0, column=1, sticky="ns")
        xscroll.grid(row=1, column=0, sticky="ew")
        table_frame.rowconfigure(0, weight=1)
        table_frame.columnconfigure(0, weight=1)
        self.tree.tag_configure("high", background="#FDE8E7")
        self.tree.tag_configure("medium", background="#FFF3D6")
        self.tree.tag_configure("low", background="#E7F5EC")
        self.tree.bind("<<TreeviewSelect>>", self.show_details)

        bottom = ttk.Frame(outer)
        bottom.pack(fill="x", pady=(8, 0))
        self.status_var = tk.StringVar(value="Hazır. Başlamaq üçün log faylı seçin və ya nümunə logu yükləyin.")
        ttk.Label(bottom, textvariable=self.status_var).pack(side="left", fill="x", expand=True)
        self.progress = ttk.Progressbar(bottom, mode="indeterminate", length=180)
        self.progress.pack(side="right")

    def _stat_card(self, parent, title, value):
        frame = ttk.LabelFrame(parent, text=title, padding=(12, 7))
        frame.pack(side="left", fill="x", expand=True, padx=(0, 8))
        label = ttk.Label(frame, text=value, font=("Segoe UI", 17, "bold"), foreground="#16324F")
        label.pack()
        return label

    def _load_sample_if_present(self):
        sample = Path(__file__).with_name("sample_auth.log")
        if sample.exists():
            self.log_path = str(sample)
            self.file_label.config(text=sample.name)

    def choose_file(self):
        path = filedialog.askopenfilename(
            title="Log faylını seçin",
            filetypes=[("Log və mətn faylları", "*.log *.txt"), ("Bütün fayllar", "*.*")]
        )
        if path:
            self.log_path = path
            self.file_label.config(text=path)

    def load_sample(self):
        sample = Path(__file__).with_name("sample_auth.log")
        if not sample.exists():
            messagebox.showerror("Xəta", "sample_auth.log faylı proqram qovluğunda tapılmadı.")
            return
        self.log_path = str(sample)
        self.file_label.config(text=sample.name)
        self.start_analysis()

    def _get_threshold(self):
        try:
            value = int(self.threshold_var.get())
            if value < 1 or value > 100000:
                raise ValueError
            return value
        except ValueError:
            raise ValueError("Uğursuz giriş həddi 1-100000 aralığında tam ədəd olmalıdır.")

    def start_analysis(self):
        if self.busy:
            return
        if not self.log_path:
            messagebox.showwarning("Log faylı", "Əvvəlcə log faylı seçin.")
            return
        try:
            threshold = self._get_threshold()
        except ValueError as exc:
            messagebox.showerror("Parametr xətası", str(exc))
            return
        self._set_busy(True, "Log faylı analiz edilir...")
        threading.Thread(target=self._analysis_worker, args=(self.log_path, threshold), daemon=True).start()

    def _analysis_worker(self, path, threshold):
        try:
            stats, lines = analyze_log(path)
            results = []
            for ip, item in stats.items():
                try:
                    version = f"IPv{ipaddress.ip_address(ip).version}"
                except ValueError:
                    version = "Naməlum"
                score, level, reasons = calculate_risk(item["failed"], None, threshold)
                results.append({
                    "ip": ip, "ip_type": version, "total": item["total"],
                    "failed": item["failed"], "score": score, "level": level,
                    "reasons": reasons, "vt": None, "examples": item["examples"]
                })
            self.root.after(0, lambda: self._analysis_done(stats, lines, results))
        except Exception as exc:
            self.root.after(0, lambda: self._worker_error(str(exc)))

    def _analysis_done(self, stats, lines, results):
        self.raw_stats = stats
        self.total_lines = lines
        self.results = results
        self._refresh_table()
        self._set_busy(False, f"Analiz tamamlandı: {lines} sətir, {len(results)} unikal IP aşkarlandı.")

    def start_vt_check(self):
        if self.busy:
            return
        if not self.results:
            messagebox.showwarning("Əvvəlcə analiz", "VirusTotal yoxlamasından əvvəl log analizi aparın.")
            return
        key = self.api_entry.get().strip()
        if not key:
            messagebox.showwarning("API açarı", "VirusTotal API açarını daxil edin. API açarı olmadan yerli log analizi işləyir.")
            return
        public_ips = [r["ip"] for r in self.results if is_public_ip(r["ip"])]
        if not public_ips:
            messagebox.showinfo("Məlumat", "Yoxlanıla bilən public IP tapılmadı.")
            return
        self._set_busy(True, f"VirusTotal yoxlaması aparılır: {len(public_ips)} IP...")
        threading.Thread(target=self._vt_worker, args=(key, public_ips), daemon=True).start()

    def _vt_worker(self, key, ips):
        updates = {}
        errors = []
        for ip in ips:
            try:
                updates[ip] = query_virustotal(ip, key)
            except Exception as exc:
                errors.append(f"{ip}: {exc}")
        self.root.after(0, lambda: self._vt_done(updates, errors))

    def _vt_done(self, updates, errors):
        threshold = self._get_threshold()
        for result in self.results:
            if result["ip"] in updates:
                result["vt"] = updates[result["ip"]]
            result["score"], result["level"], result["reasons"] = calculate_risk(
                result["failed"], result.get("vt"), threshold
            )
        self._refresh_table()
        message = f"VirusTotal yoxlaması bitdi. Uğurlu: {len(updates)}, xəta: {len(errors)}."
        if errors:
            message += "\n\nİlk xətalar:\n" + "\n".join(errors[:5])
        self._set_busy(False, message.replace("\n", " "))
        if errors:
            messagebox.showwarning("VirusTotal nəticəsi", message)
        else:
            messagebox.showinfo("VirusTotal nəticəsi", message)

    def _refresh_table(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        for r in sorted(self.results, key=lambda x: x["score"], reverse=True):
            vt = r.get("vt") or {}
            country = vt.get("country", "—")
            owner = vt.get("owner", "")
            if owner and owner != "Məlum deyil":
                country = f"{country} / {owner}"
            values = (
                r["ip"], r["ip_type"], r["total"], r["failed"], r["score"],
                r["level"], vt.get("malicious", "—"), vt.get("suspicious", "—"), country
            )
            tag = {"YÜKSƏK": "high", "ORTA": "medium", "AŞAĞI": "low"}[r["level"]]
            self.tree.insert("", "end", values=values, tags=(tag,))

        self.stat_total.config(text=str(len(self.results)))
        self.stat_high.config(text=str(sum(1 for r in self.results if r["level"] == "YÜKSƏK")))
        self.stat_medium.config(text=str(sum(1 for r in self.results if r["level"] == "ORTA")))
        self.stat_low.config(text=str(sum(1 for r in self.results if r["level"] == "AŞAĞI")))

    def show_details(self, _event=None):
        selected = self.tree.selection()
        if not selected:
            return
        values = self.tree.item(selected[0], "values")
        ip = values[0]
        result = next((r for r in self.results if r["ip"] == ip), None)
        if not result:
            return
        vt = result.get("vt") or {}
        detail_lines = [
            f"IP: {result['ip']}",
            f"Risk: {result['level']} ({result['score']}/100)",
            f"Ümumi hadisə: {result['total']}",
            f"Uğursuz giriş: {result['failed']}",
            "Səbəblər: " + "; ".join(result["reasons"]),
        ]
        if vt:
            detail_lines += [
                f"VirusTotal: zərərli={vt['malicious']}, şübhəli={vt['suspicious']}, "
                f"zərərsiz={vt['harmless']}, aşkarlanmayıb={vt['undetected']}",
                f"Ölkə: {vt['country']} | AS sahibi: {vt['owner']}"
            ]
        if result["examples"]:
            detail_lines.append("Nümunə log sətirləri:")
            detail_lines.extend("  • " + x for x in result["examples"])
        messagebox.showinfo("IP haqqında ətraflı məlumat", "\n".join(detail_lines))

    def export_pdf(self):
        if not self.results:
            messagebox.showwarning("Məlumat yoxdur", "Əvvəlcə log faylını analiz edin.")
            return
        path = filedialog.asksaveasfilename(
            title="PDF hesabatını saxla",
            defaultextension=".pdf",
            initialfile=f"IP_Threat_Report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
            filetypes=[("PDF faylı", "*.pdf")]
        )
        if not path:
            return
        try:
            create_pdf_report(self.results, self.log_path or "log", self.total_lines, path)
            messagebox.showinfo("Hazırdır", f"PDF hesabatı yaradıldı:\n{path}")
        except Exception as exc:
            messagebox.showerror("PDF xətası", str(exc))

    def _set_busy(self, busy, status):
        self.busy = busy
        self.status_var.set(status)
        if busy:
            self.progress.start(10)
        else:
            self.progress.stop()

    def _worker_error(self, error):
        self._set_busy(False, "Xəta baş verdi.")
        messagebox.showerror("Analiz xətası", error)


def main():
    root = tk.Tk()
    IPThreatAnalyzerApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
