# PyInstaller workers must be dispatched before GUI or third-party imports.
if __name__ == '__main__':
    import multiprocessing
    multiprocessing.freeze_support()

import importlib.util
import tkinter as tk
from tkinter import ttk
from tkinter import font as tkfont
import urllib.request, urllib.parse, json, threading, queue, math, time, webbrowser, os, sys, subprocess, re, hashlib
try:
    import websocket
except ImportError:
    raise SystemExit("Install: py -3 -m pip install websocket-client")
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta
from pathlib import Path
from tkinter import messagebox

import ctypes
import ctypes.wintypes


# Each embedded helper owns a Windows Job Object. Closing its handle kills
# the helper and its descendants, including on abrupt parent termination.
import atexit
import shutil
_helper_jobs = {}

def _stop_helper(proc):
    if proc is None: return
    job = _helper_jobs.pop(proc, None)
    if job:
        ctypes.WinDLL('kernel32', use_last_error=True).CloseHandle(ctypes.c_void_p(job))
    try:
        if proc.poll() is None: proc.terminate()
        proc.wait(timeout=2)
    except Exception:
        try: proc.kill()
        except Exception: pass
    folder = getattr(proc, '_activity_temp_folder', None)
    if folder and proc.poll() is not None:
        shutil.rmtree(folder, ignore_errors=True)

def _start_helper(*args, **kwargs):
    if os.name != 'nt': return subprocess.Popen(*args, **kwargs)
    from ctypes import wintypes as W
    k = ctypes.WinDLL('kernel32', use_last_error=True)
    class Basic(ctypes.Structure):
        _fields_ = [('PerProcessUserTimeLimit',ctypes.c_longlong),('PerJobUserTimeLimit',ctypes.c_longlong),('LimitFlags',W.DWORD),('MinimumWorkingSetSize',ctypes.c_size_t),('MaximumWorkingSetSize',ctypes.c_size_t),('ActiveProcessLimit',W.DWORD),('Affinity',ctypes.c_size_t),('PriorityClass',W.DWORD),('SchedulingClass',W.DWORD)]
    class IO(ctypes.Structure):
        _fields_ = [(name,ctypes.c_ulonglong) for name in ('ReadOperationCount','WriteOperationCount','OtherOperationCount','ReadTransferCount','WriteTransferCount','OtherTransferCount')]
    class Extended(ctypes.Structure):
        _fields_ = [('BasicLimitInformation',Basic),('IoInfo',IO)]+[(name,ctypes.c_size_t) for name in ('ProcessMemoryLimit','JobMemoryLimit','PeakProcessMemoryUsed','PeakJobMemoryUsed')]
    k.CreateJobObjectW.argtypes=[ctypes.c_void_p,W.LPCWSTR]; k.CreateJobObjectW.restype=W.HANDLE
    k.SetInformationJobObject.argtypes=[W.HANDLE,ctypes.c_int,ctypes.c_void_p,W.DWORD]; k.SetInformationJobObject.restype=W.BOOL
    k.AssignProcessToJobObject.argtypes=[W.HANDLE,W.HANDLE]; k.AssignProcessToJobObject.restype=W.BOOL
    k.CloseHandle.argtypes=[W.HANDLE]; k.CloseHandle.restype=W.BOOL
    job=k.CreateJobObjectW(None,None)
    if not job: raise ctypes.WinError(ctypes.get_last_error())
    proc=None
    try:
        info=Extended(); info.BasicLimitInformation.LimitFlags=0x2000
        if not k.SetInformationJobObject(job,9,ctypes.byref(info),ctypes.sizeof(info)): raise ctypes.WinError(ctypes.get_last_error())
        proc=subprocess.Popen(*args,**kwargs)
        if not k.AssignProcessToJobObject(job,int(proc._handle)): raise ctypes.WinError(ctypes.get_last_error())
        _helper_jobs[proc]=job
        argv=args[0] if args else kwargs.get('args',[])
        if '--tv-helper' in argv:
            proc._activity_temp_folder=argv[argv.index('--tv-helper')+1]
        return proc
    except BaseException:
        k.CloseHandle(job)
        if proc is not None: _stop_helper(proc)
        raise

def _helper_command(*args):
    """Build the correct command for both source and frozen workers."""
    env = os.environ.copy()
    env['ACTIVITY_SCANNER_HELPER'] = '1'
    if getattr(sys, 'frozen', False):
        env['PYINSTALLER_RESET_ENVIRONMENT'] = '1'
        return [sys.executable, *args], env
    return [sys.executable, str(Path(__file__).resolve()), *args], env


def _startup_mode(args, helper=False):
    """Do not turn unrecognized helper arguments into main windows."""
    if not args:
        return 'reject' if helper else 'main'
    if args[0] == '--tv-helper' and len(args) in (4, 5):
        if args[1] and args[2] and args[3].isdigit() and (len(args)==4 or args[4] in ('stocks','crypto')):
            return 'tv'
    if args[0] == '--finviz-helper' and len(args)==3:
        return 'finviz'
    if args[0] == '--build-self-test' and len(args)==2:
        return 'test'
    return 'reject'


def _acquire_main_mutex():
    """Only one frozen main UI per Windows session; helpers bypass this lock."""
    if os.name != 'nt' or not getattr(sys,'frozen',False):
        return True
    k = ctypes.WinDLL('kernel32', use_last_error=True)
    W = ctypes.wintypes
    k.CreateMutexW.argtypes = [ctypes.c_void_p, W.BOOL, W.LPCWSTR]
    k.CreateMutexW.restype = W.HANDLE
    k.CloseHandle.argtypes = [W.HANDLE]
    k.CloseHandle.restype = W.BOOL
    ctypes.set_last_error(0)
    handle = k.CreateMutexW(None, False, 'Local\\ActivityScanner_MainWindow')
    error = ctypes.get_last_error()
    if not handle:
        return False
    if error == 183:  # ERROR_ALREADY_EXISTS
        k.CloseHandle(handle)
        return False
    atexit.register(k.CloseHandle, handle)
    return True


def _stop_all_helpers():
    for proc in list(_helper_jobs): _stop_helper(proc)

atexit.register(_stop_all_helpers)

class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", ctypes.wintypes.DWORD),
                ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

def _dpapi_crypt(data, decrypt=False):
    if os.name != "nt":
        raise RuntimeError("Защищённое хранение API-ключей доступно в Windows.")
    raw = bytes(data)
    source_buffer = ctypes.create_string_buffer(raw)
    source = _DATA_BLOB(len(raw), ctypes.cast(source_buffer, ctypes.POINTER(ctypes.c_ubyte)))
    output = _DATA_BLOB()
    crypt = ctypes.windll.crypt32
    kernel = ctypes.windll.kernel32
    crypt.CryptProtectData.restype = ctypes.wintypes.BOOL
    crypt.CryptUnprotectData.restype = ctypes.wintypes.BOOL
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    if decrypt:
        ok = crypt.CryptUnprotectData(ctypes.byref(source), None, None, None, None, 0, ctypes.byref(output))
    else:
        description = ctypes.c_wchar_p("Activity Scanner API keys")
        ok = crypt.CryptProtectData(ctypes.byref(source), description, None, None, None, 0, ctypes.byref(output))
    if not ok:
        raise ctypes.WinError()
    try:
        return ctypes.string_at(output.pbData, output.cbData)
    finally:
        kernel.LocalFree(ctypes.cast(output.pbData, ctypes.c_void_p))

BASE='https://fapi.binance.com'; BG='#0b1017'; PANEL='#111923'; FG='#eef3fa'; UP='#00c9a7'; DOWN='#f05260'; GRID='#263342'
APP_VERSION = '0.296.11'
APP_DATA_DIR = Path(os.environ.get('LOCALAPPDATA', str(Path.home()))) / 'ActivityScanner'
APP_DATA_DIR.mkdir(parents=True, exist_ok=True)


# Update only exact public release assets from the configured repository.
# The raw manifest is the approved channel, not the latest unverified release.
def _approved_update_asset(manifest, platform_key):
    if not isinstance(manifest, dict):
        raise ValueError('Некорректный version.json.')
    version = str(manifest.get('version', '')).strip()
    if not re.fullmatch(r'v?\d+\.\d+\.\d+', version):
        raise ValueError('Некорректный номер версии в version.json.')
    tag = version.lstrip('v')
    if platform_key not in ('windows', 'python'):
        raise ValueError('Неизвестный канал обновлений.')
    info = manifest.get(platform_key)
    if not isinstance(info, dict):
        raise RuntimeError(f'Обновление {tag} для этого канала пока не разрешено.')
    name = GITHUB_EXE_ASSET if platform_key == 'windows' else GITHUB_ASSET
    url = f'https://github.com/{GITHUB_OWNER}/{GITHUB_REPO}/releases/download/v{tag}/{name}'
    if str(info.get('url', '')).strip() != url:
        raise ValueError('Неожиданный адрес файла обновления. Установка отменена.')
    digest = str(info.get('sha256', '')).strip().lower()
    if digest.startswith('sha256:'):
        digest = digest[7:]
    if not re.fullmatch(r'[0-9a-f]{64}', digest):
        raise ValueError('Нет корректной контрольной суммы SHA256. Установка отменена.')
    return tag, {'name': name, 'browser_download_url': url, 'digest': 'sha256:'+digest}


def _verify_update_payload(data, asset, frozen):
    expected = str(asset.get('digest', '')).lower()
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', expected):
        raise ValueError('Обязательная контрольная сумма SHA256 отсутствует.')
    if not isinstance(data, bytes) or len(data)<1000:
        raise ValueError('Файл обновления пуст или неполный.')
    if hashlib.sha256(data).hexdigest() != expected[7:]:
        raise ValueError('Контрольная сумма файла обновления не совпала. Установка отменена.')
    if frozen:
        if data[:2] != b'MZ' or len(data)<64:
            raise ValueError('Файл обновления не является Windows EXE.')
        pe = int.from_bytes(data[60:64], 'little')
        if pe<64 or pe+24>len(data) or data[pe:pe+4]!=b'PE\x00\x00':
            raise ValueError('Некорректный заголовок Windows EXE.')
    else:
        compile(data, GITHUB_ASSET, 'exec')
    return expected[7:]


def _windows_update_script(target, candidate, backup, digest, log, old_pid):
    """One external transaction; never relaunch from a retry loop."""
    def quote(value):
        return "'" + str(value).replace("'", "''") + "'"
    return "\n".join([
        "$ErrorActionPreference = 'Stop'",
        f"$target = {quote(target)}",
        f"$candidate = {quote(candidate)}",
        f"$backup = {quote(backup)}",
        f"$expected = {quote(digest)}",
        f"$log = {quote(log)}",
        f"$oldPid = {int(old_pid)}",
        "$processName = [IO.Path]::GetFileNameWithoutExtension($target)",
        "function Log([string]$message) { Add-Content -LiteralPath $log -Value ((Get-Date -Format o) + ' ' + $message) -Encoding UTF8 }",
        "function Check-Hash([string]$path) { if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expected) { throw 'SHA256 mismatch' } }",
        "try {",
        "  Log 'Waiting for all scanner processes to exit'",
        "  $deadline = (Get-Date).AddSeconds(120)",
        "  do {",
        "    $running = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Id -eq $oldPid -or $_.ProcessName -eq $processName })",
        "    if ($running.Count -eq 0) { break }",
        "    if ((Get-Date) -ge $deadline) { throw 'Scanner still running; original EXE left unchanged' }",
        "    Start-Sleep -Milliseconds 500",
        "  } while ($true)",
        "  Check-Hash $candidate",
        "  if (-not (Test-Path -LiteralPath $target -PathType Leaf)) { throw 'Original EXE missing' }",
        "  if (Test-Path -LiteralPath $backup) { throw 'Backup path already exists' }",
        "  # Atomic same-volume replacement, retaining the original executable.",
        "  [IO.File]::Replace($candidate, $target, $backup)",
        "  try { Check-Hash $target } catch {",
        "    [IO.File]::Replace($backup, $target, $candidate)",
        "    throw 'Installed file hash mismatch; original restored'",
        "  }",
        "  Log 'Replacement verified; launching once'",
        "  Remove-Item Env:ACTIVITY_SCANNER_HELPER -ErrorAction SilentlyContinue",
        "  Get-ChildItem Env: | Where-Object { $_.Name -like '_PYI_*' } | ForEach-Object { Remove-Item -LiteralPath ('Env:' + $_.Name) -ErrorAction SilentlyContinue }",
        "  $env:PYINSTALLER_RESET_ENVIRONMENT = '1'",
        "  Start-Process -FilePath $target -WorkingDirectory ([IO.Path]::GetDirectoryName($target)) -ErrorAction Stop",
        "  Log 'Restart requested; previous EXE retained in backup'",
        "} catch {",
        "  Log ('ERROR: ' + $_.Exception.Message)",
        "  # Never start another copy on error; leave files for manual recovery.",
        "  exit 1",
        "}",
        "exit 0",
        "",
    ])


def _external_update_environment():
    env = os.environ.copy()
    for key in list(env):
        if key.startswith('_PYI_') or key in ('ACTIVITY_SCANNER_HELPER','PYINSTALLER_RESET_ENVIRONMENT'):
            env.pop(key, None)
    return env


def _migrate_legacy_file(legacy, destination):
    """Copy old beside-program settings into LocalAppData without deleting originals."""
    try:
        legacy=Path(legacy); destination=Path(destination)
        if destination.exists() or not legacy.is_file(): return
        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary=destination.with_name(destination.name + '.migration.tmp')
        shutil.copy2(legacy, temporary)
        temporary.replace(destination)
    except OSError:
        pass
GITHUB_OWNER = 'Xlst888'
GITHUB_REPO = 'ActivityScanner-Releases'
GITHUB_ASSET = 'activity_scanner.py'
GITHUB_EXE_ASSET = 'ActivityScanner.exe'
GITHUB_MANIFEST_URL = f"https://raw.githubusercontent.com/{GITHUB_OWNER}/{GITHUB_REPO}/main/version.json"



# Local NYSE schedule, generated from exchange_calendars XNYS (2026–2030).
_US_CLOSED_DATES = frozenset(['2026-01-01', '2026-01-19', '2026-02-16', '2026-04-03', '2026-05-25', '2026-06-19', '2026-07-03', '2026-09-07', '2026-11-26', '2026-12-25', '2027-01-01', '2027-01-18', '2027-02-15', '2027-03-26', '2027-05-31', '2027-06-18', '2027-07-05', '2027-09-06', '2027-11-25', '2027-12-24', '2028-01-17', '2028-02-21', '2028-04-14', '2028-05-29', '2028-06-19', '2028-07-04', '2028-09-04', '2028-11-23', '2028-12-25', '2029-01-01', '2029-01-15', '2029-02-19', '2029-03-30', '2029-05-28', '2029-06-19', '2029-07-04', '2029-09-03', '2029-11-22', '2029-12-25', '2030-01-01', '2030-01-21', '2030-02-18', '2030-04-19', '2030-05-27', '2030-06-19', '2030-07-04', '2030-09-02', '2030-11-28', '2030-12-25'])
_US_EARLY_CLOSE = frozenset(['2026-11-27', '2026-12-24', '2027-11-26', '2028-07-03', '2028-11-24', '2029-07-03', '2029-11-23', '2029-12-24', '2030-07-03', '2030-11-29', '2030-12-24'])

def rank_compact(value):
    if value is None: return '—'
    for scale, suffix in ((1e9,'B'), (1e6,'M'), (1e3,'K')):
        if abs(value) >= scale: return f'{value/scale:.2f}{suffix}'
    return f'{value:,.0f}'


class RankTable(tk.Frame):
    """Scrollable table with independent foreground colors for each cell."""
    def __init__(self, parent, on_select=None, on_add=None):
        super().__init__(parent, bg=PANEL)
        self.on_select=on_select; self.on_add=on_add
        self.rows=[]
        self.premarket=False
        self.selected_symbol=None
        self.hover_index=None
        self.row_height=27
        self.sort_column=4
        self.sort_desc=True
        self.font=tkfont.Font(family='Segoe UI',size=10)
        self.header_font=tkfont.Font(family='Segoe UI',size=9,weight='bold')
        self.ticker_font=tkfont.Font(family='Segoe UI',size=10,weight='bold')
        self.header=tk.Canvas(self,bg='#1b2837',height=25,highlightthickness=0)
        self.header.pack(fill='x',padx=(0,12))
        body=tk.Frame(self,bg=PANEL); body.pack(fill='both',expand=True)
        self.canvas=tk.Canvas(body,bg=PANEL,highlightthickness=0,yscrollincrement=self.row_height)
        scroll=ttk.Scrollbar(body,orient='vertical',command=self.canvas.yview,style='US.Vertical.TScrollbar')
        self.canvas.configure(yscrollcommand=scroll.set)
        scroll.pack(side='right',fill='y'); self.canvas.pack(side='left',fill='both',expand=True)
        self.canvas.bind('<Configure>',lambda e:self.redraw())
        self.canvas.bind('<MouseWheel>',lambda e:self.canvas.yview_scroll(-int(e.delta/120),'units'))
        self.canvas.bind('<Motion>',self._hover_row)
        self.canvas.bind('<Leave>',self._clear_hover)
        self.canvas.bind('<Button-1>',self.copy_ticker)
        self.canvas.bind('<Button-3>',self.add_ticker)
        self.header.bind('<Button-1>',self.sort_click)
    def _hover_row(self,event):
        index=int(self.canvas.canvasy(event.y)//self.row_height)
        if index != self.hover_index:
            self.hover_index=index if 0 <= index < len(self.rows) else None
            self.redraw()
    def _clear_hover(self,event=None):
        if self.hover_index is not None:
            self.hover_index=None
            self.redraw()
    def copy_ticker(self,event):
        i=int(self.canvas.canvasy(event.y)//self.row_height)
        if 0<=i<len(self.rows):
            self.selected_symbol=self.rows[i][0]
            self.clipboard_clear(); self.clipboard_append(self.selected_symbol)
            self.redraw()
            if self.on_select: self.on_select(self.selected_symbol)
    def add_ticker(self,event):
        i=int(self.canvas.canvasy(event.y)//self.row_height)
        if 0<=i<len(self.rows) and self.on_add:
            self.on_add(self.rows[i], self.premarket)
    def sort_click(self,event):
        width=max(1,self.canvas.winfo_width())
        edge=0
        for j,weight in zip(self.column_keys,self.weights):
            edge+=width*weight
            if event.x<edge:
                if j is None: return
                self.sort_desc=not self.sort_desc if self.sort_column==j else j not in (0,1)
                self.sort_column=j
                self.set_rows(self.rows)
                break
    column_keys=(0,1,2,3,4,6,8,9)
    weights=(.115,.20,.105,.12,.12,.10,.12,.12)
    def set_rows(self,rows):
        j=self.sort_column
        rows=[tuple(r[:9])+(rank_gap_left(r,self.premarket),) for r in rows]
        offset=self.canvas.yview()[0]
        present=[r for r in rows if r[j] is not None and r[j]!='']
        missing=[r for r in rows if r[j] is None or r[j]=='']
        self.rows=sorted(present,key=lambda r:r[j].casefold() if isinstance(r[j],str) else r[j],reverse=self.sort_desc)+missing
        self.redraw(); self.canvas.yview_moveto(offset)
    def redraw(self):
        c=self.canvas; w=max(1,c.winfo_width()); c.delete('all'); self.header.delete('all')
        weights=self.weights
        edges=[0]
        for weight in weights: edges.append(edges[-1]+w*weight)
        for j,label in enumerate(('Ticker','Company','Price','Pre %' if self.premarket else 'Gap %','Volume','RVOL','Change %','Gap Left %')):
            self.header.create_text((edges[j]+edges[j+1])/2,12,text=label+(" ↓" if self.sort_desc else " ↑") if self.column_keys[j]==self.sort_column else label,fill=FG,font=self.header_font)
        for i,(symbol,name,price,gap,volume,turnover,rvol,sector,change,gap_left) in enumerate(self.rows):
            y=i*self.row_height
            row_bg = '#244c83' if symbol==self.selected_symbol else ('#303d4b' if i==self.hover_index else (PANEL if i%2==0 else '#172433'))
            c.create_rectangle(0,y,w,y+self.row_height,fill=row_bg,outline='')
            vals=(symbol,name,f'{price:.2f}',f'{gap:+.2f}%',rank_compact(volume),f'{rvol:.2f}x' if rvol is not None else 'Н/Д',f'{change:+.2f}%' if change is not None and not self.premarket else '—',f'{gap_left:.1f}%' if gap_left is not None else '—')
            for j,value in enumerate(vals):
                font=self.ticker_font if j==0 else self.font
                value=str(value); available=max(0,edges[j+1]-edges[j]-12)
                if font.measure(value)>available:
                    while value and font.measure(value+'…')>available: value=value[:-1]
                    value=value+'…' if value else ''
                color='#eef0f4'
                if j==0: color='#9bcdf5'
                elif j==3: color=('#42e6a4' if gap>0 else '#ff626c') if abs(gap)>=10 else (UP if gap>0 else DOWN)
                elif j==5 and rvol is not None: color='#ff9f43' if rvol>=10 else '#e5b64e' if rvol>=5 else color
                elif j==6 and change is not None and not self.premarket: color=UP if change>0 else DOWN if change<0 else color
                c.create_text(edges[j]+6 if j in (0,1) else edges[j+1]-6,y+self.row_height/2,text=value,anchor='w' if j in (0,1) else 'e',fill=color,font=font)
        c.configure(scrollregion=(0,0,w,max(c.winfo_height(),len(self.rows)*self.row_height)))


def us_day_kind(day):
    if day.weekday() >= 5:
        return 'weekend'
    if day.isoformat() in _US_CLOSED_DATES:
        return 'holiday'
    if day.isoformat() in _US_EARLY_CLOSE:
        return 'early'
    return 'normal'

def us_session_clock(now=None):
    from zoneinfo import ZoneInfo
    from datetime import timezone
    tz = ZoneInfo('America/New_York')
    now = datetime.now(tz) if now is None else now.astimezone(tz)
    def bounds(day):
        key = day.isoformat()
        if us_day_kind(day) in ('weekend', 'holiday'):
            return None
        def at(h, m=0):
            return datetime(day.year, day.month, day.day, h, m, tzinfo=tz)
        early = key in _US_EARLY_CLOSE
        return at(4), at(9,30), at(13 if early else 16), at(17 if early else 20)
    b = bounds(now.date())
    if b and b[0] <= now < b[1]:
        phase, target, label = 'PRE-MARKET', b[1], 'До открытия'
    elif b and b[1] <= now < b[2]:
        phase, target, label = 'MARKET OPEN', b[2], 'До закрытия'
    else:
        phase = 'AFTER-HOURS' if b and b[2] <= now < b[3] else 'CLOSED'
        label = 'До открытия'
        day = now.date()
        while True:
            candidate = bounds(day)
            if candidate and candidate[1] > now:
                target = candidate[1]
                break
            day += timedelta(days=1)
    seconds = max(0, math.ceil((target.astimezone(timezone.utc)-now.astimezone(timezone.utc)).total_seconds()))
    return now, phase, label, seconds

def yahoo_finance_market_overview(symbols=("SPY", "QQQ", "DIA")):
    """Fetch key-free daily quotes from Yahoo Finance's unofficial chart endpoint."""
    results = []
    today = datetime.now().date()
    for requested in symbols:
        symbol = str(requested)
        url = (
            "https://query1.finance.yahoo.com/v8/finance/chart/"
            + urllib.parse.quote(symbol, safe="")
            + "?range=5d&interval=1d"
        )
        request = urllib.request.Request(
            url,
            headers={
                "Accept": "application/json",
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                              "AppleWebKit/537.36 Chrome/120.0 Safari/537.36",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                payload = json.loads(response.read().decode("utf-8"))
            chart = payload.get("chart") or {}
            if chart.get("error"):
                raise ValueError(str(chart["error"].get("description") or chart["error"]))
            entries = chart.get("result") or []
            if not entries:
                raise ValueError("Источник не вернул котировку")

            result = entries[0]
            meta = result.get("meta") or {}
            timestamps = result.get("timestamp") or []
            quote_rows = ((result.get("indicators") or {}).get("quote") or [{}])
            closes = quote_rows[0].get("close") or []

            # Keep timestamp/close pairs aligned and ignore missing candles.
            candles = []
            for stamp, close in zip(timestamps, closes):
                if close is not None:
                    candles.append((datetime.fromtimestamp(int(stamp)).date(), float(close)))
            if len(candles) < 2:
                raise ValueError("Недостаточно дневных свечей для расчёта изменения")

            last_day, last_close = candles[-1]
            previous_close = candles[-2][1]

            # During today's regular session Yahoo includes an unfinished daily
            # candle. Use its live regularMarketPrice and the prior candle close.
            # When no candle for today exists (closed/pre-market), show the latest
            # completed close and compare it with the preceding session.
            if last_day == today:
                price = meta.get("regularMarketPrice") or last_close
                previous = previous_close
            else:
                price = last_close
                previous = previous_close

            price = float(price)
            previous = float(previous)
            if price <= 0 or previous <= 0:
                raise ValueError("Некорректная цена или предыдущее закрытие")

            results.append({
                "symbol": symbol,
                "price": price,
                "prev": previous,
                "source": "Yahoo Finance",
            })
        except Exception as exc:
            results.append({
                "symbol": symbol,
                "error": f"Yahoo Finance: {str(exc)[:90]}",
                "source": "Yahoo Finance",
            })
    return results




_opend_shutdown = threading.Event()


def _require_opend(host="127.0.0.1", port=11111):
    """Avoid starting SDK threads when the local quote service is unavailable."""
    import socket
    if _opend_shutdown.is_set():
        raise RuntimeError("Activity Scanner завершает работу")
    try:
        with socket.create_connection((host, int(port)), timeout=0.75):
            pass
    except OSError as exc:
        raise RuntimeError(f"Moomoo OpenD недоступен ({host}:{port})") from exc
    if _opend_shutdown.is_set():
        raise RuntimeError("Activity Scanner завершает работу")


def moomoo_market_quotes(host="127.0.0.1", port=11111, symbols=("SPY", "QQQ", "DIA")):
    """Fetch US ETF snapshots from the user's local Moomoo OpenD quote service."""
    _require_opend(host, port)
    try:
        from moomoo import OpenQuoteContext, RET_OK
    except Exception as exc:
        raise RuntimeError("Не найден пакет moomoo-api. Установи: py -3 -m pip install moomoo-api") from exc

    code_map = {symbol: f"US.{symbol}" for symbol in symbols}
    quote_ctx = None
    try:
        quote_ctx = OpenQuoteContext(host=host, port=int(port))
        ret, frame = quote_ctx.get_market_snapshot(code_list=list(code_map.values()))
        if ret != RET_OK:
            raise RuntimeError(f"Moomoo OpenD вернул ошибку: {frame}")
        rows = []
        for symbol, code in code_map.items():
            match = frame[frame["code"] == code] if "code" in frame.columns else frame.iloc[0:0]
            if match.empty:
                rows.append({"symbol": symbol, "error": f"Moomoo: нет snapshot для {code}", "source": "Moomoo OpenD"})
                continue
            item = match.iloc[0]
            price = item.get("last_price")
            previous = item.get("prev_close_price")
            if price is None or previous is None or float(price) <= 0 or float(previous) <= 0:
                rows.append({"symbol": symbol, "error": f"Moomoo: некорректная цена {code}", "source": "Moomoo OpenD"})
                continue
            change = (float(price) - float(previous)) / float(previous) * 100.0
            rows.append({"symbol": symbol, "price": float(price), "prev": float(previous),
                         "change_pct": change, "source": "Moomoo OpenD"})
        return rows
    finally:
        if quote_ctx is not None:
            try:
                quote_ctx.close()
            except Exception:
                pass



def _moomoo_safe_float(value):
    try:
        number = float(value)
        return number if math.isfinite(number) else None
    except (TypeError, ValueError):
        return None


def moomoo_us_snapshots(symbols, host="127.0.0.1", port=11111):
    """Fetch US stock snapshots from the authenticated local Moomoo OpenD."""
    _require_opend(host, port)
    try:
        from moomoo import OpenQuoteContext, RET_OK
    except Exception as exc:
        raise RuntimeError("Не найден пакет moomoo-api. Установи: py -3 -m pip install moomoo-api") from exc
    cleaned = list(dict.fromkeys(re.sub(r"[^A-Z0-9.\-]", "", str(x).upper()) for x in symbols if str(x).strip()))
    if not cleaned:
        return {}
    ctx = None
    try:
        ctx = OpenQuoteContext(host=host, port=int(port))
        codes = [f"US.{symbol}" for symbol in cleaned]
        ret, frame = ctx.get_market_snapshot(code_list=codes)
        if ret != RET_OK:
            raise RuntimeError(f"Moomoo snapshot: {frame}")
        rows = {}
        for _, item in frame.iterrows():
            code = str(item.get("code", ""))
            symbol = code.split(".", 1)[-1] if "." in code else code
            rows[symbol] = {key: item.get(key) for key in (
                "update_time", "last_price", "open_price", "high_price", "low_price",
                "prev_close_price", "volume", "pre_price", "pre_high_price",
                "pre_low_price", "pre_volume", "pre_turnover", "pre_change_rate",
                "after_price", "after_high_price", "after_low_price", "after_volume",
                "after_turnover", "after_change_rate", "overnight_price",
                "overnight_high_price", "overnight_low_price", "overnight_volume",
                "overnight_turnover", "name")}
        return rows
    finally:
        if ctx is not None:
            try: ctx.close()
            except Exception: pass


_scan_universe_cache = (0, [])
_scan_sector_cache = {}

def rank_sector(item):
    for key in ("sector", "sector_name"):
        value=str(item.get(key, "")).strip()
        if value.lower() not in ("", "nan", "none", "n/a", "--", "<na>"): return value
    return None

def moomoo_scan_session(now=None):
    ny, phase, _, _ = us_session_clock(now)
    day = ny.date()
    if phase == 'CLOSED' and (ny.hour < 4 or us_day_kind(day) in ('weekend','holiday')):
        day -= timedelta(days=1)
    while us_day_kind(day) in ('weekend','holiday'):
        day -= timedelta(days=1)
    return phase, day.isoformat()


RANK_DEFAULTS = {'gap': 3.0, 'price': 5.0, 'rvol': 0.0, 'volume': 0.0}

def rank_filter_values(values):
    result = {}
    for key in RANK_DEFAULTS:
        value = float(str(values[key]).strip().replace(',', '.'))
        if not math.isfinite(value) or value < 0 or (key == 'volume' and not value.is_integer()):
            raise ValueError(f'Некорректное значение: {key}')
        result[key] = value
    return result

def rank_filter_path():
    path=APP_DATA_DIR/'moomoo_filters.json'
    _migrate_legacy_file(Path(__file__).resolve().parent/'activity_scanner_data'/'moomoo_filters.json',path)
    return path

def rank_load_filters():
    try:
        return rank_filter_values({**RANK_DEFAULTS, **json.loads(rank_filter_path().read_text(encoding='utf-8'))})
    except (OSError, ValueError, TypeError, KeyError):
        return RANK_DEFAULTS.copy()

def rank_save_filters(values):
    path = rank_filter_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix('.tmp')
    temp.write_text(json.dumps(values, indent=2), encoding='utf-8')
    temp.replace(path)

def rank_gap_left(row, premarket=False):
    gap, change = row[3], row[8]
    return max(0.0, 100.0*change/gap) if not premarket and gap and change is not None else None

def rank_matches(row, phase, filters):
    return (row[3] != 0 and abs(row[3]) >= filters['gap'] and row[2] >= filters['price']
            and row[4] >= filters['volume'] and (phase == 'PRE-MARKET' or filters['rvol'] == 0
            or (row[6] is not None and row[6] >= filters['rvol'])))

def premarket_snapshot_row(item, filters):
    code = str(item.get('code',''))
    price, change, volume, turnover = [_moomoo_safe_float(item.get(k)) for k in ('pre_price','pre_change_rate','pre_volume','pre_turnover')]
    reasons = []
    if not code.startswith('US.'): reasons.append('Нет кода US')
    if price is None or price <= 0 or price < filters['price']: reasons.append('Цена ниже фильтра или Н/Д')
    if change is None or change == 0 or abs(change) < filters['gap']: reasons.append('Pre Change ниже фильтра или Н/Д')
    if volume is None or volume <= 0 or volume < filters['volume']: reasons.append('Объём ниже фильтра или Н/Д')
    if reasons: return None, '; '.join(reasons)
    return (code[3:],str(item.get('name','')),price,change,int(volume),turnover,None,rank_sector(item) or _scan_sector_cache.get(code),change), 'Проходит фильтры PRE (не истинный гэп)'

def moomoo_rank_scan(phase, session_date, progress=lambda text: None, filters=None, watch=None, partial=lambda rows: None):
    filters = rank_filter_values(filters if filters is not None else RANK_DEFAULTS)
    min_gap, min_price, min_rvol, min_volume = (filters[k] for k in ('gap','price','rvol','volume'))
    _require_opend()
    from moomoo import OpenQuoteContext, RET_OK, Market, SecurityType
    global _scan_universe_cache
    ctx = OpenQuoteContext(host='127.0.0.1', port=11111)
    rows = {}
    failed = 0
    try:
        if not _scan_universe_cache[1] or time.monotonic()-_scan_universe_cache[0]>3600:
            ret, universe = ctx.get_stock_basicinfo(Market.US, SecurityType.STOCK)
            if ret != RET_OK: raise RuntimeError(str(universe))
            codes = []
            for _, item in universe.iterrows():
                name = str(item.get('name',''))
                code = str(item.get('code',''))
                subtype = str(item.get('stock_type','')).upper()
                exchange = str(item.get('exchange_type','')).upper()
                # OpenD does not provide US OTC/Pink quotes through get_market_snapshot.
                # Keep only supported primary exchanges; exclude US_PINK and unknown listings.
                if exchange not in ('US_NASDAQ','US_NYSE','US_AMEX'): continue
                if subtype in ('ETF','ETN','WARRANT','PREFERRED','UNIT'): continue
                if re.search(r'\b(ETF|ETN|WARRANTS?|PREFERRED|PFD|UNITS?)\b',name,re.I): continue
                if code.startswith('US.'):
                    codes.append(code)
                    _scan_sector_cache[code]=rank_sector(item)
            _scan_universe_cache = (time.monotonic(), list(dict.fromkeys(codes)))
        codes = _scan_universe_cache[1]
        if not codes: raise RuntimeError('Пустой список инструментов')
        allowed = set(codes)
        if watch is not None:
            codes = [c for c in watch if c in allowed]
        # Broker-provided regular-session volume ratio; not a premarket RVOL.
        ratios = {}
        if phase != 'PRE-MARKET' and watch is not None:
            ratios = {c: v for c, v in watch.items()}
        elif phase != 'PRE-MARKET' and min_rvol > 0:
            from moomoo import SimpleFilter, StockField
            f = SimpleFilter()
            f.stock_field = StockField.VOLUME_RATIO
            f.filter_min = min_rvol
            f.is_no_filter = False
            begin = 0
            while True:
                progress(f'Moomoo: RVOL · получено {begin}')
                ret, result = ctx.get_stock_filter(market=Market.US, filter_list=[f], begin=begin, num=200)
                if ret != RET_OK: raise RuntimeError('RVOL: '+str(result))
                last, total, items = result
                for item in items:
                    value = _moomoo_safe_float(item[f])
                    if value is not None and value >= min_rvol and item.stock_code in allowed:
                        ratios[item.stock_code] = value
                if last: break
                if not items: raise RuntimeError('RVOL: пустая промежуточная страница')
                begin += len(items)
                time.sleep(3)
            if min_rvol > 0: codes = [c for c in codes if c in ratios]
        if phase == 'PRE-MARKET':
            seen = 0
            for i in range(0, len(codes), 200):
                progress(f'Moomoo PRE: {i}/{len(codes)} · найдено {len(rows)}')
                ret, frame = ctx.get_market_snapshot(code_list=codes[i:i+200])
                if ret != RET_OK:
                    failed += 1
                else:
                    seen += len(frame)
                    for _, item in frame.iterrows():
                        row, reason = premarket_snapshot_row(item, filters)
                        if row is not None:
                            rows[str(item.get('code'))] = row
                partial(list(rows.values()))
                if i+200 < len(codes): time.sleep(1.5)
            if not seen: raise RuntimeError('Нет доступных snapshot премаркета')
            return sorted(rows.values(),key=lambda r:r[4],reverse=True), f'PRE · snapshot {seen}/{len(codes)} · ошибок {failed} · Pre Change, не Gap · RVOL Н/Д · дата PRE не подтверждена', failed==0 and seen==len(codes)
        seen = 0
        for i in range(0,len(codes),200):
            progress(f"Moomoo: котировки {i}/{len(codes)} · RVOL > {min_rvol:g}")
            ret, frame = ctx.get_market_snapshot(code_list=codes[i:i+200])
            if ret != RET_OK:
                failed += 1
            else:
                seen += len(frame)
                for _, item in frame.iterrows():
                    if str(item.get('update_time',''))[:10] != session_date: continue
                    code=str(item.get('code',''))
                    price,op,prev,volume,turnover=[_moomoo_safe_float(item.get(k)) for k in ('last_price','open_price','prev_close_price','volume','turnover')]
                    if price is None or price<=0 or price<min_price or not op or op<0 or not prev or prev<0 or volume is None or volume<=0 or volume<min_volume: continue
                    gap=(op-prev)/prev*100
                    if gap==0 or abs(gap)<min_gap: continue
                    rows[code]=(code[3:],str(item.get('name','')),price,gap,int(volume),turnover,ratios.get(code),rank_sector(item) or _scan_sector_cache.get(code),(price-prev)/prev*100)
            partial(list(rows.values()))
            if i+200 < len(codes): time.sleep(1.5)
        if codes and not seen: raise RuntimeError('Нет доступных snapshot основной сессии')
        label=f'{phase} · {session_date} · snapshot {seen}/{len(codes)} · RVOL '+(f'≥ {min_rvol:g}' if min_rvol else 'выкл')
        if failed: label+=f' · ошибок пакетов: {failed}'
        return sorted(rows.values(),key=lambda r:r[4],reverse=True),label,failed==0 and seen==len(codes)
    finally:
        ctx.close()


def moomoo_history_quota(host="127.0.0.1", port=11111):
    """Return the broker-reported rolling 7-day historical candlestick quota."""
    _require_opend(host, port)
    try:
        from moomoo import OpenQuoteContext, RET_OK
    except Exception as exc:
        raise RuntimeError("Не найден пакет moomoo-api. Установи: py -3 -m pip install moomoo-api") from exc
    ctx = None
    try:
        ctx = OpenQuoteContext(host=host, port=int(port))
        ret, data = ctx.get_history_kl_quota(get_detail=False)
        if ret != RET_OK:
            raise RuntimeError(str(data))
        used = remain = None
        if hasattr(data, "used_quota"):
            used = int(data.used_quota)
            remain = int(data.remain_quota)
        elif isinstance(data, dict):
            used = int(data.get("used_quota"))
            remain = int(data.get("remain_quota"))
        elif isinstance(data, (tuple, list)) and len(data) >= 2:
            used, remain = int(data[0]), int(data[1])
        if used is None or remain is None:
            raise ValueError(f"Неизвестный формат ответа квоты: {data!r}")
        return {"used": used, "remaining": remain, "total": used + remain,
                "source": "Moomoo OpenD", "period_days": 7}
    finally:
        if ctx is not None:
            try: ctx.close()
            except Exception: pass


def _moomoo_history_cache_path(symbol):
    folder = APP_DATA_DIR / 'data' / 'moomoo_history_cache'
    folder.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Z0-9.\-]", "", str(symbol).upper())
    path=folder / f"{safe}_5m.json"
    legacy=Path(__file__).resolve().parent/'activity_scanner_data'/'moomoo_history_cache'/path.name
    _migrate_legacy_file(legacy,path)
    return path


def _moomoo_load_cached_bars(symbol):
    path = _moomoo_history_cache_path(symbol)
    if not path.exists():
        return None, None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        bars = []
        for item in payload.get("bars", []):
            dt = datetime.strptime(str(item["dt"]), "%Y-%m-%d %H:%M:%S")
            bars.append({"dt": dt, "open": float(item["open"]), "high": float(item["high"]),
                         "low": float(item["low"]), "close": float(item["close"]),
                         "volume": float(item.get("volume", 0)),
                         "turnover": _moomoo_safe_float(item.get("turnover"))})
        return (bars or None), payload.get("saved_at")
    except Exception:
        return None, None


def _moomoo_save_cached_bars(symbol, bars, start, end):
    path = _moomoo_history_cache_path(symbol)
    payload = {"symbol": symbol, "timeframe": "5m", "start": start, "end": end,
               "saved_at": datetime.now().astimezone().isoformat(timespec="seconds"),
               "bars": [{"dt": b["dt"].strftime("%Y-%m-%d %H:%M:%S"), "open": b["open"],
                         "high": b["high"], "low": b["low"], "close": b["close"],
                         "volume": b["volume"], "turnover": b.get("turnover")} for b in bars]}
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    os.replace(temp, path)


def moomoo_daily_gap_row(symbol, snapshot):
    """Build the regular-session gap row using Moomoo's current snapshot."""
    from zoneinfo import ZoneInfo
    now_ny = datetime.now(ZoneInfo("America/New_York"))
    previous = _moomoo_safe_float(snapshot.get("prev_close_price"))
    price = _moomoo_safe_float(snapshot.get("last_price"))
    open_price = _moomoo_safe_float(snapshot.get("open_price"))
    volume = int(_moomoo_safe_float(snapshot.get("volume")) or 0)
    if not previous or previous <= 0:
        return {"symbol": symbol, "error": "Moomoo не вернул предыдущее закрытие"}
    if not price or price <= 0:
        return {"symbol": symbol, "error": "Moomoo не вернул текущую цену"}
    if not open_price or open_price <= 0:
        return {"symbol": symbol, "error": "Moomoo не вернул цену открытия основной сессии"}
    update_time = str(snapshot.get("update_time") or "")
    quote_date = update_time[:10]
    if us_session_clock(now_ny)[1] == 'MARKET OPEN':
        try:
            age = (now_ny.replace(tzinfo=None) - datetime.fromisoformat(update_time[:19])).total_seconds()
            if not -60 <= age <= 300:
                return {"symbol": symbol, "error": "Moomoo: котировка вне допустимого интервала актуальности"}
        except ValueError:
            return {"symbol": symbol, "error": "Moomoo: неизвестное время котировки"}
    return {
        "symbol": symbol, "date": quote_date, "open": open_price, "price": price,
        "prev": previous, "gap": (open_price - previous) / previous * 100.0,
        "volume": volume, "last_quote_at": update_time,
        "is_market_open": True, "source": "Moomoo OpenD snapshot"
    }


def moomoo_intraday_batch(symbols, status_cb=None, host="127.0.0.1", port=11111):
    """Load recent 5m historical bars from Moomoo and calculate VWAP, OR and intraday RVOL."""
    _require_opend(host, port)
    try:
        from moomoo import OpenQuoteContext, RET_OK, KLType, AuType
    except Exception as exc:
        raise RuntimeError("Не найден пакет moomoo-api. Установи: py -3 -m pip install moomoo-api") from exc
    from zoneinfo import ZoneInfo
    cleaned = list(dict.fromkeys(re.sub(r"[^A-Z0-9.\-]", "", str(x).upper()) for x in symbols if str(x).strip()))
    results = {}
    today = datetime.now(ZoneInfo("America/New_York")).date()
    start = (today - timedelta(days=14)).isoformat()
    end = today.isoformat()
    ctx = None
    try:
        ctx = OpenQuoteContext(host=host, port=int(port))
        for index, symbol in enumerate(cleaned, 1):
            try:
                cache_used = False
                try:
                    ret, data, page_key = ctx.request_history_kline(
                        f"US.{symbol}", start=start, end=end, ktype=KLType.K_5M,
                        autype=AuType.NONE, max_count=1000, extended_time=False)
                    if ret != RET_OK:
                        raise RuntimeError(str(data))
                    if data is None or data.empty:
                        raise ValueError("Moomoo не вернул 5-минутные исторические свечи")
                    bars = []
                    for _, item in data.iterrows():
                        try:
                            dt = datetime.strptime(str(item.get("time_key"))[:19], "%Y-%m-%d %H:%M:%S")
                            vals = [_moomoo_safe_float(item.get(k)) for k in ("open", "high", "low", "close", "volume")]
                            if any(v is None for v in vals[:4]):
                                continue
                            bars.append({"dt": dt, "open": vals[0], "high": vals[1], "low": vals[2],
                                         "close": vals[3], "volume": vals[4] or 0.0,
                                         "turnover": _moomoo_safe_float(item.get("turnover"))})
                        except (ValueError, TypeError):
                            continue
                    if page_key is not None:
                        raise ValueError("Неполная история Moomoo: требуется следующая страница")
                    if not bars:
                        raise ValueError("В ответе Moomoo нет корректных 5-минутных свечей")
                    _moomoo_save_cached_bars(symbol, bars, start, end)
                except Exception as request_exc:
                    cached_bars, cached_at = _moomoo_load_cached_bars(symbol)
                    if not cached_bars:
                        raise request_exc
                    bars = cached_bars
                    cache_used = True
                now = datetime.now(ZoneInfo("America/New_York")).replace(tzinfo=None)
                regular = {b["dt"]: b for b in bars if (9, 30) < (b["dt"].hour, b["dt"].minute) <= (16, 0)
                           and b["dt"].minute % 5 == 0 and b["dt"] <= now}
                sessions = {}
                for bar in sorted(regular.values(), key=lambda b: b["dt"]):
                    sessions.setdefault(bar["dt"].date(), []).append(bar)
                today_bars = sessions.get(today, [])
                if not today_bars:
                    raise ValueError("Нет закрытых 5м свечей текущей сессии")
                current = today_bars[-1]
                if (now-current["dt"]).total_seconds() > 600:
                    raise ValueError("Последняя закрытая свеча старше 10 минут")
                def slots(seq):
                    return [(b["dt"].hour, b["dt"].minute) for b in seq]
                expected = [(9 + (35 + 5*i)//60, (35 + 5*i)%60) for i in range(len(today_bars))]
                if slots(today_bars) != expected:
                    raise ValueError("Пропущены свечи основной сессии")
                cum_volume = sum(b["volume"] for b in today_bars)
                turnover_ok = all(b["volume"] >= 0 and (b["volume"] == 0 or
                    (b["turnover"] is not None and b["turnover"] > 0 and
                     b["low"] * .995 <= b["turnover"]/b["volume"] <= b["high"] * 1.005)) for b in today_bars)
                cum_pv = sum((b["turnover"] or 0) for b in today_bars if b["volume"] > 0) if turnover_ok else sum(((b["high"] + b["low"] + b["close"]) / 3.0) * b["volume"] for b in today_bars)
                vwap = cum_pv / cum_volume if cum_volume > 0 else None
                opening_ranges = {}
                for minutes, count in ((5, 1), (15, 3), (30, 6)):
                    subset = today_bars[:count]
                    ready = len(subset) == count
                    opening_ranges[str(minutes)] = {"high": max(b["high"] for b in subset) if ready else None,
                        "low": min(b["low"] for b in subset) if ready else None, "ready": ready}
                previous_days = sorted(d for d in sessions if d < today)[-20:]
                current_index = len(today_bars)
                historical_cumulative = [sum(b["volume"] for b in sessions[d][:current_index])
                    for d in previous_days if slots(sessions[d][:current_index]) == expected]
                rvol = None
                if len(historical_cumulative) >= 5:
                    avg = sum(historical_cumulative) / len(historical_cumulative)
                    if avg > 0: rvol = cum_volume / avg
                prev5 = today_bars[-6:-1]
                avg5 = sum(b["volume"] for b in prev5) / len(prev5) if len(prev5) == 5 else None
                results[symbol] = {
                    "date": str(today), "last": current["close"], "last_open": current["open"],
                    "last_high": current["high"], "last_low": current["low"],
                    "last_volume": current["volume"],
                    "last_3_closes": [b["close"] for b in today_bars[-3:]],
                    "recent_bars": [{"dt": b["dt"].strftime("%Y-%m-%d %H:%M:%S"),
                                     "open": b["open"], "high": b["high"], "low": b["low"],
                                     "close": b["close"], "volume": b["volume"]}
                                    for b in today_bars[-16:]],
                    "last_volume_vs_avg5": current["volume"] / avg5 if avg5 and avg5 > 0 else None,
                    "session_volume": cum_volume, "vwap": vwap,
                    "vwap_method": "turnover/volume" if turnover_ok else "HLC3 approximation",
                    "opening_high": opening_ranges["30"]["high"],
                    "opening_low": opening_ranges["30"]["low"],
                    "opening_range_ready": opening_ranges["30"]["ready"],
                    "opening_ranges": opening_ranges, "bars_count": len(today_bars),
                    "intraday_rvol": rvol, "history_days": len(historical_cumulative),
                    "bar_time": current["dt"].strftime("%H:%M ET"),
                    "source": "Локальный кэш Moomoo 5m" if cache_used else "Moomoo OpenD 5m",
                    "cache_used": cache_used}
            except Exception as exc:
                results[symbol] = {"error": f"Moomoo 5м {symbol}: {str(exc)[:180]}"}
            if status_cb: status_cb(f"Moomoo OpenD 5м: {symbol} ({index}/{len(cleaned)})")
    finally:
        if ctx is not None:
            try: ctx.close()
            except Exception: pass
    return results


def moomoo_extended_watch_rows(symbols, phase="PRE-MARKET", host="127.0.0.1", port=11111):
    """Build a transparent pre/after-hours watchlist from documented Moomoo snapshot fields."""
    snapshots = moomoo_us_snapshots(symbols, host, port)
    rows = []
    is_pre = str(phase).upper() == "PRE-MARKET"
    session_name = "premarket" if is_pre else "after-hours"
    price_key = "pre_price" if is_pre else "after_price"
    high_key = "pre_high_price" if is_pre else "after_high_price"
    low_key = "pre_low_price" if is_pre else "after_low_price"
    volume_key = "pre_volume" if is_pre else "after_volume"
    turnover_key = "pre_turnover" if is_pre else "after_turnover"

    for symbol in symbols:
        snap = snapshots.get(symbol)
        if not snap:
            rows.append({"symbol": symbol, "gap": None, "price": None, "prev": None, "volume": 0,
                         "intraday": {"error": f"{phase}: Moomoo snapshot отсутствует для {symbol}"},
                         "premarket": {"error": f"Нет snapshot Moomoo для {symbol}"}})
            continue

        prev = _moomoo_safe_float(snap.get("prev_close_price"))
        last = _moomoo_safe_float(snap.get(price_key))
        high = _moomoo_safe_float(snap.get(high_key))
        low = _moomoo_safe_float(snap.get(low_key))
        volume = _moomoo_safe_float(snap.get(volume_key))
        turnover = _moomoo_safe_float(snap.get(turnover_key))
        update_time = str(snap.get("update_time") or "")
        regular_close = _moomoo_safe_float(snap.get("last_price"))
        session_change = _moomoo_safe_float(snap.get("pre_change_rate" if is_pre else "after_change_rate"))
        if last and session_change is not None and session_change > -100:
            prev = last / (1.0 + session_change / 100.0)

        if not prev or prev <= 0:
            rows.append({"symbol": symbol, "gap": None, "price": None, "prev": None, "volume": 0,
                         "intraday": {"error": f"{phase}: Moomoo не вернул prev_close_price"},
                         "premarket": {"error": f"Нет reference close; snapshot update: {update_time or 'неизвестно'}"}})
            continue

        if not last or last <= 0:
            if volume is not None and volume > 0:
                detail = f"{phase}: объём {int(volume):,} получен, но {price_key} отсутствует/равен нулю"
            else:
                detail = f"{phase}: Moomoo snapshot пока не содержит сделок {session_name} (цена и объём отсутствуют)"
            rows.append({
                "symbol": symbol, "gap": None, "price": None, "prev": prev, "volume": int(volume or 0),
                "intraday": {"error": detail + "; гэп по live цене не рассчитывается, VWAP основной сессии не рассчитывается"},
                "premarket": {"error": f"Нет live {session_name} цены; reference close ${prev:.2f}; snapshot update {update_time or 'неизвестно'}",
                              "reference_close": prev, "reference_date": update_time[:10],
                              "volume": int(volume or 0), "turnover": turnover,
                              "snapshot_update_time": update_time, "regular_close": regular_close}
            })
            continue

        high = high if high and high > 0 else last
        low = low if low and low > 0 else last
        gap_pct = session_change if session_change is not None and session_change > -100 else (last / prev - 1.0) * 100.0
        range_pct = ((high - low) / prev * 100.0) if prev > 0 else 0.0
        position = (last - low) / (high - low) if high > low else 0.5
        rows.append({
            "symbol": symbol, "gap": gap_pct, "price": last, "prev": prev,
            "volume": int(volume or 0), "last_quote_at": update_time,
            "premarket": {
                "last": last, "prev_close": prev, "reference_close": regular_close or prev,
                "gap": gap_pct, "high": high, "low": low, "range_pct": range_pct,
                "position_in_range": position, "volume_available": volume is not None,
                "volume": int(volume or 0), "turnover": turnover or 0,
                "session": session_name, "source": "Moomoo OpenD snapshot",
                "snapshot_update_time": update_time,
            },
            "intraday": {"error": f"{phase}: 5м VWAP основной сессии не рассчитывается по extended-hours snapshot"}
        })
    return rows



def alpaca_market_snapshot(key, secret):
    """Initial previous-close/current snapshot for SPY, QQQ and DIA using Alpaca IEX."""
    params = urllib.parse.urlencode({"symbols": "SPY,QQQ,DIA", "feed": "iex"})
    payload = alpaca_get("https://data.alpaca.markets/v2/stocks/snapshots?" + params, key, secret)
    rows = []
    for symbol in ("SPY", "QQQ", "DIA"):
        snap = payload.get(symbol) or {}
        previous = (snap.get("prevDailyBar") or {}).get("c")
        trade = snap.get("latestTrade") or {}
        quote = snap.get("latestQuote") or {}
        price = trade.get("p")
        if price is None:
            bid, ask = quote.get("bp"), quote.get("ap")
            if bid and ask:
                price = (float(bid) + float(ask)) / 2.0
        if previous is None or price is None or float(previous) <= 0:
            rows.append({"symbol": symbol, "error": "Нет snapshot в Alpaca IEX"})
            continue
        rows.append({"symbol": symbol, "price": float(price), "prev": float(previous),
                     "source": "Alpaca IEX", "time": trade.get("t") or quote.get("t")})
    return rows



_td_lock=threading.Lock()
_td_times=[]
_td_cache={}
def td_fetch(url, status_cb=None, timeout=30, ttl=90, retries=3):
    """Rate-limited Twelve Data request with cache and bounded transient retries."""
    with _td_lock:
        cached=_td_cache.get(url)
        if cached and time.monotonic()-cached[0]<ttl:
            return cached[1]

    rate_wait_used=False
    last_error=None
    for attempt in range(max(1, int(retries))):
        # Basic plan: conservatively allow no more than eight requests in 61 sec.
        while True:
            with _td_lock:
                now=time.monotonic()
                _td_times[:]=[stamp for stamp in _td_times if now-stamp<61]
                if len(_td_times)<8:
                    _td_times.append(now)
                    wait_for=0
                else:
                    wait_for=max(1, math.ceil(61-(now-_td_times[0])))
            if wait_for<=0:
                break
            if status_cb:
                status_cb(f'Лимит Twelve Data Basic: следующий запрос через {wait_for} сек.')
            time.sleep(min(1, wait_for))

        try:
            req=urllib.request.Request(url,headers={'Accept':'application/json','User-Agent':'ActivityScanner/1.0'})
            with urllib.request.urlopen(req,timeout=timeout) as response:
                data=json.load(response)
            if isinstance(data,dict) and (data.get('status')=='error' or data.get('code')):
                message=str(data.get('message') or data.get('code') or 'Ошибка Twelve Data')
                is_rate=('429' in message or 'rate limit' in message.lower() or 'api credits' in message.lower())
                if is_rate and not rate_wait_used and attempt < retries-1:
                    rate_wait_used=True
                    if status_cb: status_cb('Twelve Data сообщил о лимите. Повтор через 61 сек.')
                    time.sleep(61)
                    continue
                return data
            with _td_lock:
                _td_cache[url]=(time.monotonic(),data)
            return data
        except Exception as exc:
            last_error=exc
            code=getattr(exc,'code',None)
            is_rate=(code==429 or '429' in str(exc) or 'rate limit' in str(exc).lower())
            if is_rate and not rate_wait_used and attempt < retries-1:
                rate_wait_used=True
                if status_cb: status_cb('HTTP 429 от Twelve Data. Повтор через 61 сек.')
                time.sleep(61)
                continue
            transient=(code is None or code>=500 or code==429)
            if attempt < retries-1 and transient:
                delay=min(8, 2 ** attempt)
                if status_cb: status_cb(f'Временная ошибка Twelve Data: повтор через {delay} сек. ({attempt+1}/{retries-1})')
                time.sleep(delay)
                continue
            raise
    if last_error:
        raise last_error
    raise RuntimeError('Twelve Data: запрос не выполнен')

def twelvedata_daily_batch(symbols, api_key, status_cb=None):
    """Fetch one fresh Twelve Data quote per ticker and calculate the session gap.

    The quote endpoint returns the current regular-session quote, session open,
    previous close and volume. Basic plans do not provide US pre/post-market
    quotes, so those values can remain unchanged outside regular market hours.
    """
    cleaned = []
    for symbol in symbols:
        symbol = re.sub(r"[^A-Z0-9.\-]", "", str(symbol).upper())
        if symbol and symbol not in cleaned:
            cleaned.append(symbol)

    results = []
    for index, symbol in enumerate(cleaned):
        params = urllib.parse.urlencode({"symbol": symbol, "apikey": api_key})
        url = "https://api.twelvedata.com/quote?" + params
        req = urllib.request.Request(
            url,
            headers={"Accept": "application/json", "User-Agent": "ActivityScanner/1.0"})
        try:
            data = td_fetch(url,status_cb,25)

            if not isinstance(data, dict):
                raise ValueError("Некорректный ответ Twelve Data")
            if data.get("status") == "error" or data.get("code"):
                raise ValueError(str(data.get("message") or data.get("code") or "Ошибка API"))

            price = float(data.get("close") or 0)
            session_open = float(data.get("open") or 0)
            prev_close = float(data.get("previous_close") or 0)
            volume = int(float(data.get("volume") or 0))
            if price <= 0 or session_open <= 0 or prev_close <= 0:
                raise ValueError("API не вернул цену, Open или Previous Close")

            gap = (session_open - prev_close) / prev_close * 100.0
            results.append({
                "symbol": symbol,
                "date": str(data.get("datetime") or ""),
                "open": session_open,
                "price": price,
                "prev": prev_close,
                "gap": gap,
                "volume": volume,
                "is_market_open": data.get("is_market_open"),
                "last_quote_at": data.get("last_quote_at"),
                "source": "quote"
            })
        except Exception as exc:
            results.append({"symbol": symbol, "error": str(exc)})

        if status_cb:
            status_cb(f"Twelve Data Quote: обработано {index + 1} из {len(cleaned)} тикеров")
    return results



def twelvedata_intraday_batch(symbols, api_key, status_cb=None):
    """Fetch 5-minute regular-session bars and derive VWAP, opening range and intraday RVOL."""
    cleaned = list(dict.fromkeys(
        re.sub(r"[^A-Z0-9.\-]", "", str(symbol).upper())
        for symbol in symbols
        if re.sub(r"[^A-Z0-9.\-]", "", str(symbol).upper())
    ))
    results = {}
    for offset in range(0, len(cleaned), 8):
        batch = cleaned[offset:offset + 8]
        for symbol in batch:
            params = urllib.parse.urlencode({
                "symbol": symbol,
                "interval": "5min",
                "outputsize": "1800",
                "timezone": "America/New_York",
                "apikey": api_key
            })
            url = "https://api.twelvedata.com/time_series?" + params
            req = urllib.request.Request(
                url, headers={"Accept": "application/json", "User-Agent": "ActivityScanner/1.0"})
            try:
                payload = td_fetch(url,status_cb,30)
                if not isinstance(payload, dict) or payload.get("status") == "error" or not payload.get("values"):
                    message = payload.get("message", "Нет 5-минутных данных") if isinstance(payload, dict) else "Некорректный ответ API"
                    results[symbol] = {"error": str(message)}
                    continue

                bars = []
                for item in payload.get("values", []):
                    stamp = str(item.get("datetime", "")).replace("T", " ")
                    try:
                        dt = datetime.strptime(stamp[:19], "%Y-%m-%d %H:%M:%S")
                        bar = {
                            "dt": dt, "open": float(item["open"]),
                            "high": float(item["high"]), "low": float(item["low"]),
                            "close": float(item["close"]), "volume": float(item.get("volume") or 0)
                        }
                        bars.append(bar)
                    except (ValueError, TypeError, KeyError):
                        continue
                bars.sort(key=lambda x: x["dt"])
                # Only regular US session. Basic plan does not include pre/post-market bars.
                regular = [b for b in bars if (b["dt"].hour, b["dt"].minute) >= (9, 30)
                           and (b["dt"].hour, b["dt"].minute) < (16, 0)]
                if not regular:
                    results[symbol] = {"error": "Нет свечей основной сессии 09:30–16:00 ET"}
                    continue

                sessions = {}
                for bar in regular:
                    sessions.setdefault(bar["dt"].date(), []).append(bar)
                today = max(sessions)
                today_bars = sessions[today]
                previous_days = sorted(d for d in sessions if d < today)[-20:]

                cum_volume = 0.0
                cum_pv = 0.0
                vwap = None
                for bar in today_bars:
                    typical = (bar["high"] + bar["low"] + bar["close"]) / 3.0
                    cum_volume += bar["volume"]
                    cum_pv += typical * bar["volume"]
                    if cum_volume > 0:
                        vwap = cum_pv / cum_volume

                opening_ranges = {}
                for minutes, bar_count in ((5, 1), (15, 3), (30, 6)):
                    opening_bars = today_bars[:bar_count]
                    ready = len(opening_bars) == bar_count
                    opening_ranges[str(minutes)] = {
                        "high": max((b["high"] for b in opening_bars), default=None) if ready else None,
                        "low": min((b["low"] for b in opening_bars), default=None) if ready else None,
                        "ready": ready,
                    }
                opening_high = opening_ranges["30"]["high"]
                opening_low = opening_ranges["30"]["low"]
                current = today_bars[-1]
                current_cum_volume = sum(b["volume"] for b in today_bars)
                previous_five = today_bars[-6:-1]
                previous_five_avg_volume = (
                    sum(b["volume"] for b in previous_five) / len(previous_five)
                    if len(previous_five) == 5 else None
                )
                last_volume_vs_avg5 = (
                    current["volume"] / previous_five_avg_volume
                    if previous_five_avg_volume and previous_five_avg_volume > 0 else None
                )
                current_bar_index = len(today_bars)
                historical_cumulative = []
                for day in previous_days:
                    day_bars = sessions[day]
                    if len(day_bars) >= current_bar_index:
                        historical_cumulative.append(sum(b["volume"] for b in day_bars[:current_bar_index]))
                intraday_rvol = None
                if len(historical_cumulative) >= 5:
                    avg_cum = sum(historical_cumulative) / len(historical_cumulative)
                    if avg_cum > 0:
                        intraday_rvol = current_cum_volume / avg_cum

                results[symbol] = {
                    "date": str(today),
                    "last": current["close"],
                    "last_open": current["open"],
                    "last_high": current["high"],
                    "last_low": current["low"],
                    "last_volume": current["volume"],
                    "last_volume_vs_avg5": last_volume_vs_avg5,
                    "recent_bars": [{"dt": b["dt"].strftime("%Y-%m-%d %H:%M:%S"),
                                     "open": b["open"], "high": b["high"], "low": b["low"],
                                     "close": b["close"], "volume": b["volume"]}
                                    for b in today_bars[-16:]],
                    "session_volume": current_cum_volume,
                    "vwap": vwap,
                    "opening_high": opening_high,
                    "opening_low": opening_low,
                    "opening_range_ready": opening_ranges["30"]["ready"],
                    "opening_ranges": opening_ranges,
                    "bars_count": len(today_bars),
                    "intraday_rvol": intraday_rvol,
                    "history_days": len(historical_cumulative),
                    "bar_time": current["dt"].strftime("%H:%M ET")
                }
            except Exception as exc:
                results[symbol] = {"error": str(exc)}
            if status_cb:
                status_cb(f"Twelve Data 5м: {symbol} обработан ({len(results)}/{len(cleaned)})")
    return results


def twelvedata_premarket_batch(symbols, api_key, status_cb=None, session="premarket"):
    """Fetch extended-hours 5m OHLC for premarket or after-hours ET. Extended bars have no volume."""
    cleaned = list(dict.fromkeys(
        re.sub(r"[^A-Z0-9.\-]", "", str(symbol).upper())
        for symbol in symbols
        if re.sub(r"[^A-Z0-9.\-]", "", str(symbol).upper())
    ))
    results = {}
    today = datetime.now(__import__("zoneinfo").ZoneInfo("America/New_York")).date()
    unsupported_reason = None
    for index, symbol in enumerate(cleaned, 1):
        if unsupported_reason:
            results[symbol] = {"error": unsupported_reason}
            continue
        params = urllib.parse.urlencode({
            "symbol": symbol, "interval": "5min", "outputsize": "5000",
            "timezone": "America/New_York", "prepost": "true", "apikey": api_key
        })
        url = "https://api.twelvedata.com/time_series?" + params
        try:
            payload = td_fetch(url, status_cb, 30)
            if not isinstance(payload, dict) or payload.get("status") == "error" or not payload.get("values"):
                message = payload.get("message", "Нет extended-hours данных") if isinstance(payload, dict) else "Некорректный ответ API"
                raise ValueError(str(message))
            bars = []
            for item in payload.get("values", []):
                try:
                    stamp = str(item.get("datetime", "")).replace("T", " ")
                    dt = datetime.strptime(stamp[:19], "%Y-%m-%d %H:%M:%S")
                    bars.append({
                        "dt": dt, "open": float(item["open"]), "high": float(item["high"]),
                        "low": float(item["low"]), "close": float(item["close"])
                    })
                except (ValueError, TypeError, KeyError):
                    continue
            bars.sort(key=lambda b: b["dt"])
            today_bars = [b for b in bars if b["dt"].date() == today]
            if session == "afterhours":
                extended = [b for b in today_bars if (16, 0) <= (b["dt"].hour, b["dt"].minute) < (20, 0)]
                regular = [b for b in today_bars if (9, 30) <= (b["dt"].hour, b["dt"].minute) < (16, 0)]
                if not extended:
                    raise ValueError("Нет after-hours свечей 16:00–20:00 ET")
                if not regular:
                    raise ValueError("Нет свечей основной сессии для сравнения")
                reference_close = regular[-1]["close"]
                session_label = "after-hours"
            else:
                extended = [b for b in today_bars if (4, 0) <= (b["dt"].hour, b["dt"].minute) < (9, 30)]
                previous_regular = [
                    b for b in bars if b["dt"].date() < today and
                    (9, 30) <= (b["dt"].hour, b["dt"].minute) < (16, 0)
                ]
                if not extended:
                    raise ValueError("Нет премаркетных свечей 04:00–09:30 ET")
                if not previous_regular:
                    raise ValueError("Нет предыдущего регулярного закрытия в истории")
                reference_close = previous_regular[-1]["close"]
                session_label = "premarket"
            last = extended[-1]["close"]
            high = max(b["high"] for b in extended)
            low = min(b["low"] for b in extended)
            first = extended[0]["open"]
            results[symbol] = {
                "last": last, "prev_close": reference_close,
                "gap": (last / reference_close - 1) * 100 if reference_close else None,
                "high": high, "low": low, "first_open": first,
                "range_pct": (high - low) / reference_close * 100 if reference_close else None,
                "position_in_range": (last - low) / (high - low) if high > low else 0.5,
                "bars_count": len(extended), "bar_time": extended[-1]["dt"].strftime("%H:%M ET"),
                "volume_available": False, "session": session_label,
                "source": "Twelve Data prepost=true"
            }
        except Exception as exc:
            message = str(exc)
            results[symbol] = {"error": message}
            if any(word in message.lower() for word in ("pro plan", "premium", "prepost", "extended hours", "permission", "not available on your plan")):
                unsupported_reason = message
        if status_cb:
            status_cb(f"Twelve Data Premarket: {symbol} ({index}/{len(cleaned)})")
    return results


def alpaca_get(url, key, secret, timeout=20):
    req=urllib.request.Request(url,headers={
        "APCA-API-KEY-ID":key,
        "APCA-API-SECRET-KEY":secret,
        "Accept":"application/json"})
    with urllib.request.urlopen(req,timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))

def alpaca_snapshot_symbols(symbols, key, secret, status_cb=None):
    """Fetch current IEX snapshot data for an imported Finviz symbol list."""
    cleaned=[]
    for symbol in symbols:
        symbol=re.sub(r"[^A-Z0-9.\-]", "", str(symbol).upper())
        if symbol and symbol not in cleaned:
            cleaned.append(symbol)
    rows=[]
    for offset in range(0,len(cleaned),100):
        batch=cleaned[offset:offset+100]
        params=urllib.parse.urlencode({"symbols":",".join(batch),"feed":"iex"})
        url="https://data.alpaca.markets/v2/stocks/snapshots?"+params
        snapshots=alpaca_get(url,key,secret)
        for symbol in batch:
            snap=snapshots.get(symbol)
            if not snap:
                rows.append({"symbol":symbol,"error":"Нет snapshot в IEX"})
                continue
            prev=(snap.get("prevDailyBar") or {}).get("c")
            latest=(snap.get("latestTrade") or {}).get("p")
            minute=(snap.get("minuteBar") or {}).get("c")
            daily=(snap.get("dailyBar") or {})
            price=latest if latest is not None else minute
            if prev is None or price is None or float(prev)<=0:
                rows.append({"symbol":symbol,"error":"Недостаточно данных IEX"})
                continue
            prev=float(prev); price=float(price)
            rows.append({
                "symbol":symbol,"price":price,"prev":prev,
                "gap":(price-prev)/prev*100,
                "volume":int(daily.get("v") or 0),
                "rvol":None,
                "trade_time":(snap.get("latestTrade") or {}).get("t")
            })
        if status_cb:
            status_cb(f"Получены котировки {min(offset+len(batch),len(cleaned))} из {len(cleaned)} тикеров (IEX)")
    return rows

def alpaca_gap_scan(key, secret, status_cb=None):
    """First-stage universe scan: active US equities, snapshot last trade vs previous daily close."""
    base="https://paper-api.alpaca.markets"
    assets=alpaca_get(base+"/v2/assets?status=active&asset_class=us_equity",key,secret)
    symbols=[a.get("symbol","") for a in assets
             if a.get("status")=="active" and a.get("class","us_equity")=="us_equity"
             and a.get("symbol") and a.get("exchange") not in ("OTC",)]
    found=[]
    total=len(symbols)
    for offset in range(0,total,100):
        batch=symbols[offset:offset+100]
        url="https://data.alpaca.markets/v2/stocks/snapshots?"+urllib.parse.urlencode({
            "symbols":",".join(batch),"feed":"iex"})
        try:
            snaps=alpaca_get(url,key,secret)
            for sym,snap in snaps.items():
                prev=(snap.get("prevDailyBar") or {}).get("c")
                last=(snap.get("latestTrade") or {}).get("p")
                daily=(snap.get("dailyBar") or {})
                if prev is None or last is None:
                    continue
                prev=float(prev); last=float(last)
                if prev<=0 or last<5:
                    continue
                gap=(last-prev)/prev*100
                if abs(gap)>=3:
                    found.append({
                        "symbol":sym,"price":last,"prev":prev,"gap":gap,
                        "volume":int(daily.get("v") or 0),
                        "rvol":None
                    })
        except Exception as exc:
            # Keep going if a batch has a bad symbol or temporary provider error.
            if status_cb: status_cb(f"Пакет {offset//100+1}: {exc}")
        if status_cb:
            status_cb(f"Проверено {min(offset+len(batch),total)} из {total} тикеров; найдено {len(found)}")
        time.sleep(0.32)  # stay below the documented free-plan request limit
    found.sort(key=lambda x:abs(x["gap"]),reverse=True)
    return found,total

# Binance-only persistent HTTPS pool. Each connection is leased exclusively.
import http.client
import ssl
import logging
from logging.handlers import RotatingFileHandler
_CRYPTO_HTTP_POOL = queue.LifoQueue(maxsize=12)
_CRYPTO_SSL = ssl.create_default_context()
_CRYPTO_PERF = logging.getLogger('activity.crypto.performance')
_CRYPTO_PERF.propagate = False
_CRYPTO_PERF_LOCK = threading.Lock()

def crypto_perf(stage, started, detail=''):
    try:
        if not _CRYPTO_PERF.handlers:
            with _CRYPTO_PERF_LOCK:
                if not _CRYPTO_PERF.handlers:
                    folder=APP_DATA_DIR / 'data'
                    folder.mkdir(parents=True,exist_ok=True)
                    handler=RotatingFileHandler(folder/(f'crypto_chart_{os.getpid()}.log' if '--tv-helper' in sys.argv else 'crypto_performance.log'),maxBytes=2000000,backupCount=2,encoding='utf-8')
                    handler.setFormatter(logging.Formatter('%(asctime)s %(message)s'))
                    _CRYPTO_PERF.addHandler(handler); _CRYPTO_PERF.setLevel(logging.INFO)
        _CRYPTO_PERF.info('%s %.1f ms %s',stage,(time.perf_counter()-started)*1000,detail)
    except Exception: pass

def fetch(path,params=None):
    target=path+('?' + urllib.parse.urlencode(params) if params else '')
    url=BASE+target
    # Preserve urllib proxy behavior on machines configured to use a proxy.
    if urllib.request.getproxies().get('https') and not urllib.request.proxy_bypass('fapi.binance.com'):
        started=time.perf_counter()
        try:
            with urllib.request.urlopen(url,timeout=5) as r:return json.load(r)
        finally:crypto_perf('HTTPS proxy',started,target)
    for attempt in range(2):
        started=time.perf_counter(); conn=None; reused=False; keep=False
        try:
            if attempt==0:
                try:
                    conn,stamp=_CRYPTO_HTTP_POOL.get_nowait()
                    if time.monotonic()-stamp>25:conn.close(); conn=None
                    else:reused=conn.sock is not None
                except queue.Empty:pass
            if conn is None:conn=http.client.HTTPSConnection('fapi.binance.com',timeout=5,context=_CRYPTO_SSL)
            conn.request('GET',target,headers={'Accept':'application/json','Connection':'keep-alive','User-Agent':'ActivityScanner/0.259'})
            with conn.getresponse() as response:
                body=response.read(); status=response.status; headers=response.headers
                keep=not response.will_close and conn.sock is not None
                if status!=200:
                    import io
                    raise urllib.error.HTTPError(url,status,response.reason,headers,io.BytesIO(body))
            result=json.loads(body)
            crypto_perf('HTTPS reused' if reused else 'HTTPS new',started,target)
            return result
        except urllib.error.HTTPError:
            crypto_perf('HTTPS HTTP error',started,target); raise
        except (OSError,http.client.HTTPException) as exc:
            keep=False; crypto_perf('HTTPS failed',started,target+' '+type(exc).__name__)
            if not reused or attempt:raise urllib.error.URLError(exc) from exc
        finally:
            if conn is not None:
                if keep:
                    try:_CRYPTO_HTTP_POOL.put_nowait((conn,time.monotonic()))
                    except queue.Full:conn.close()
                else:conn.close()

def relative_volume(data, now_ms=None):
    now_ms = int(time.time()*1000) if now_ms is None else now_ms
    closed = [k for k in data if int(k[6]) < now_ms]
    if len(closed)<51:return None
    def ratio(c, baseline, fraction=1):
        avg=sum(float(k[7]) for k in baseline)/len(baseline)
        return float(c[7])/avg/fraction if avg>0 else 0
    result=ratio(closed[-1],closed[-51:-1])
    current=data[-1]
    elapsed=(now_ms-int(current[0]))/300000
    if int(current[6])>=now_ms and 1/3<=elapsed<=1:
        result=max(result,ratio(current,closed[-50:],elapsed))
    return result

def load(symbol,tf,n):return fetch('/fapi/v1/klines',dict(symbol=symbol,interval=tf,limit=n))
# Persistent crypto candle cache; only completed candles are written.
import sqlite3
_CRYPTO_DB = APP_DATA_DIR / 'data' / 'crypto_cache.db'
_CRYPTO_DB_LOCK = threading.RLock()
_CRYPTO_STEP = {'1m':60000,'5m':300000,'15m':900000,'30m':1800000,'1h':3600000,'1d':86400000}

def crypto_db_read(key, count=2000, before=None):
    started=time.perf_counter()
    try:
        with _CRYPTO_DB_LOCK:
            if not _CRYPTO_DB.exists(): return []
            from contextlib import closing
            with closing(sqlite3.connect(str(_CRYPTO_DB), timeout=2)) as db:
                rows=db.execute('SELECT payload FROM candles WHERE symbol=? AND tf=? AND ts<? ORDER BY ts DESC LIMIT ?', (*key, before if before is not None else 2**63-1, count)).fetchall()
                return [json.loads(r[0]) for r in reversed(rows)]
    except (OSError, sqlite3.Error, ValueError): return []
    finally:crypto_perf("SQLite read",started,str(key)+" count="+str(count))

def crypto_db_write(key, data):
    now=int(time.time()*1000)
    rows=[(*key,int(k[0]),json.dumps(k,separators=(',',':'))) for k in data if int(k[6])<now]
    if not rows:return
    try:
        from contextlib import closing
        with _CRYPTO_DB_LOCK:
            _CRYPTO_DB.parent.mkdir(parents=True,exist_ok=True)
            with closing(sqlite3.connect(str(_CRYPTO_DB),timeout=2)) as db, db:
                db.execute('PRAGMA max_page_count=480000')
                db.execute('CREATE TABLE IF NOT EXISTS candles(symbol TEXT,tf TEXT,ts INTEGER,payload TEXT,PRIMARY KEY(symbol,tf,ts)) WITHOUT ROWID')
                db.executemany('INSERT OR REPLACE INTO candles VALUES(?,?,?,?)',rows)
                db.execute('DELETE FROM candles WHERE symbol=? AND tf=? AND ts < COALESCE((SELECT ts FROM candles WHERE symbol=? AND tf=? ORDER BY ts DESC LIMIT 1 OFFSET 9999),0)',(*key,*key))
    except (OSError,sqlite3.Error):pass

# Persistent US-equity candle history. Kept in the same LocalAppData
# data folder as the Binance cache, independently of the install directory.
_STOCK_DB = APP_DATA_DIR / 'data' / 'stock_cache.db'
_STOCK_DB_LOCK = threading.RLock()
_STOCK_HISTORY_LIMIT = 10000
_STOCK_INITIAL_CACHE = 2000
_STOCK_CACHE_BATCH = 1500

def stock_db_read(key, count=_STOCK_HISTORY_LIMIT, before=None):
    """Read the most recent cached stock bars for (symbol, timeframe)."""
    try:
        count=max(1,min(_STOCK_HISTORY_LIMIT,int(count)))
        with _STOCK_DB_LOCK:
            if not _STOCK_DB.exists(): return []
            from contextlib import closing
            with closing(sqlite3.connect(str(_STOCK_DB), timeout=3)) as db:
                if before is None:
                    rows=db.execute(
                        'SELECT payload FROM stock_candles WHERE symbol=? AND tf=? ORDER BY ts DESC LIMIT ?',
                        (str(key[0]),str(key[1]),count)
                    ).fetchall()
                else:
                    rows=db.execute(
                        'SELECT payload FROM stock_candles WHERE symbol=? AND tf=? AND ts<? ORDER BY ts DESC LIMIT ?',
                        (str(key[0]),str(key[1]),str(before),count)
                    ).fetchall()
                return [tuple(json.loads(row[0])) for row in reversed(rows)]
    except (OSError,sqlite3.Error,ValueError,TypeError,IndexError):
        return []

def stock_db_write(key, data):
    """Upsert stock bars and retain up to 10,000 bars per symbol/timeframe."""
    rows=[]
    for bar in data or []:
        try:
            if len(bar)<6: continue
            stamp=str(bar[0])
            payload=json.dumps([stamp,float(bar[1]),float(bar[2]),float(bar[3]),float(bar[4]),float(bar[5])],separators=(',',':'))
            rows.append((str(key[0]),str(key[1]),stamp,payload))
        except (TypeError,ValueError,IndexError):
            continue
    if not rows: return
    try:
        from contextlib import closing
        with _STOCK_DB_LOCK:
            _STOCK_DB.parent.mkdir(parents=True,exist_ok=True)
            with closing(sqlite3.connect(str(_STOCK_DB),timeout=3)) as db, db:
                db.execute('CREATE TABLE IF NOT EXISTS stock_candles(symbol TEXT,tf TEXT,ts TEXT,payload TEXT,PRIMARY KEY(symbol,tf,ts)) WITHOUT ROWID')
                db.executemany('INSERT OR REPLACE INTO stock_candles VALUES(?,?,?,?)',rows)
                db.execute(
                    "DELETE FROM stock_candles WHERE symbol=? AND tf=? AND ts < COALESCE((SELECT ts FROM stock_candles WHERE symbol=? AND tf=? ORDER BY ts DESC LIMIT 1 OFFSET ?), '')",
                    (str(key[0]),str(key[1]),str(key[0]),str(key[1]),_STOCK_HISTORY_LIMIT-1)
                )
    except (OSError,sqlite3.Error):
        pass

def merge_stock_bars(*groups):
    """Merge cached and fresh bars by timestamp, preferring the later group."""
    merged={}
    for group in groups:
        for bar in group or []:
            try:
                if len(bar)<6: continue
                stamp=str(bar[0])
                merged[stamp]=(stamp,float(bar[1]),float(bar[2]),float(bar[3]),float(bar[4]),float(bar[5]))
            except (TypeError,ValueError,IndexError):
                continue
    return [merged[stamp] for stamp in sorted(merged)]

def crypto_cached_history(key, oldest, count):
    cached=crypto_db_read(key,count,oldest)
    step=_CRYPTO_STEP[key[1]]
    # Return the contiguous cached suffix immediately, even if it is short.
    contiguous=[]; expected=oldest-step
    for k in reversed(cached):
        if int(k[0])!=expected:break
        contiguous.append(k); expected-=step
    if contiguous:return list(reversed(contiguous)),False
    params=dict(symbol=key[0],interval=key[1],limit=count,endTime=oldest-1)
    for attempt in range(3):
        try:
            data=fetch('/fapi/v1/klines',params)
            crypto_db_write(key,data)
            return data,len(data)<count
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            if isinstance(exc,urllib.error.HTTPError) or attempt==2:raise
            time.sleep(.4*(attempt+1))

def detect_levels(data):
    # Only unbroken extrema; anchor at the outermost first touch.
    if len(data)<20:return []
    d=data[-1000:]; h=[float(k[2]) for k in d]; l=[float(k[3]) for k in d]; c=[float(k[4]) for k in d]
    tr=[max(h[i]-l[i],abs(h[i]-c[i-1]),abs(l[i]-c[i-1])) for i in range(1,len(d))]
    out=[]
    for side,values,opposite in [('R',h,l),('S',[-x for x in l],[-x for x in h])]:
        suffix=values.copy()
        for i in range(len(d)-2,-1,-1):suffix[i]=max(values[i],suffix[i+1])
        pivots=[i for i in range(2,len(d)-2) if values[i]==max(values[i-2:i+3]) and values[i]>values[i-1]]
        for i in pivots:
            price=values[i]
            if suffix[i+1]>price:continue
            atr=sum(tr[max(0,i-14):i])/min(i,14)
            if atr<=0:continue
            for j in pivots:
                if j<i+3:continue
                if not 0<=price-values[j]<=atr*.30:continue
                if min(values[i],values[j])-min(opposite[i+1:j])<atr:continue
                if any(x[2]==side and x[1]==(price if side=='R' else -price) for x in out):break
                out.append((int(d[i][0]),price if side=='R' else -price,side)); break
    return out

def level_distance(levels,price):
    return min((abs(p-price)/price*100 for _,p,_ in levels),default=float('inf')) if price>0 else float('inf')

def prune_levels(levels, candles):
    return [x for x in levels if not any(int(k[0])>=x[0] and (float(k[2])>x[1] if x[2]=='R' else float(k[3])<x[1]) for k in candles)]

MAX_HISTORY=10000
HISTORY_BATCH=1000
class LiveFeed:
    def __init__(self):
        self.lock=threading.Lock(); self.keys=set(); self.latest={}; self.state='Подключение'; self.version=0
        self._stop = threading.Event()
        threading.Thread(target=self.run,daemon=True,name='CryptoLiveFeed').start()
    def stop(self):
        self._stop.set()
    def subscribe(self,keys):
        with self.lock:
            if keys!=self.keys:
                self.keys=set(keys); self.version+=1
                self.latest={k:v for k,v in self.latest.items() if k in keys}
    def drain(self):
        with self.lock:
            result=self.latest; self.latest={}; return result,self.state
    def run(self):
        def streams(keys):
            return [f'{sym.lower()}@kline_{tf}' for sym,tf in sorted(keys)]
        request_id=0
        while not self._stop.is_set():
            with self.lock: keys=set(self.keys)
            if not keys:
                self._stop.wait(.2); continue
            ws=None
            try:
                ws=websocket.create_connection('wss://fstream.binance.com/market/stream?streams='+'/'.join(streams(keys)),timeout=3)
                ws.settimeout(.5)
                subscribed=keys
                with self.lock:self.state='Ожидание свечей'
                last=time.monotonic()
                while not self._stop.is_set():
                    with self.lock: desired=set(self.keys)
                    for method,changed in [('SUBSCRIBE',desired-subscribed),('UNSUBSCRIBE',subscribed-desired)]:
                        if changed:
                            request_id+=1
                            ws.send(json.dumps(dict(method=method,params=streams(changed),id=request_id)))
                    if desired!=subscribed:
                        subscribed=desired
                        last=time.monotonic()
                    try: raw=ws.recv()
                    except websocket.WebSocketTimeoutException:
                        if subscribed and time.monotonic()-last>15:raise RuntimeError('Нет данных')
                        continue
                    if not raw:raise RuntimeError('Соединение закрыто')
                    envelope=json.loads(raw)
                    if 'code' in envelope or envelope.get('error'):raise RuntimeError('Ошибка подписки')
                    msg=envelope.get('data',envelope); k=msg.get('k')
                    if not k:continue
                    key=(k['s'],k['i']); candle=[k['t'],k['o'],k['h'],k['l'],k['c'],k['v']]
                    with self.lock:
                        if key in self.keys:
                            last=time.monotonic()
                            self.latest.setdefault(key,{})[k['t']]=candle
                            self.state='LIVE'
            except Exception:
                with self.lock:self.state='Переподключение'
                self._stop.wait(2)
            finally:
                if ws:
                    try:ws.close()
                    except Exception:pass
class Chart(tk.Frame):
    def __init__(self,parent,app,symbol,tf,large=False):
        super().__init__(parent,bg=PANEL,highlightthickness=1,highlightbackground="#344456")
        self.app=app; self.symbol=symbol; self.tf=tf; self.large=large; self.data=[]; self.row=None; self.error=None; self.n=None; self.offset=0; self.y_range=None; self.drag=None
        self.history_busy=False; self.history_done=False; self.history_retry=0
        header_bar=tk.Frame(self,bg=PANEL); header_bar.pack(fill='x')
        self.header=tk.Label(header_bar,bg=PANEL,fg=FG,anchor='w',font=('Segoe UI',10,'bold'),padx=5); self.header.pack(side='left')
        self.header_change=tk.Label(header_bar,bg=PANEL,fg=FG,anchor='w',font=('Segoe UI',9,'bold')); self.header_change.pack(side='left')
        self.header_stats=tk.Label(header_bar,bg=PANEL,fg='#aab8c9',anchor='w',font=('Segoe UI',9)); self.header_stats.pack(side='left',fill='x',expand=True)
        for widget in (header_bar,self.header,self.header_change,self.header_stats):
            widget.bind('<Double-Button-1>',lambda e:self.app.open_chart(self)); widget.bind('<Button-1>',lambda e:self.app.select_chart(self))
        self.host=tk.Frame(self,bg=BG); self.host.pack(fill='both',expand=True)
        self.notice=tk.Label(self.host,bg=BG,fg=FG,text='Загрузка графика…'); self.notice.place(relx=.5,rely=.5,anchor='center')
        self.proc=None; self.hwnd=None; self.payload=None; self.folder=None; self.failed=False; self._retry_at=0; self._retry_count=0
        # Throttle full-history serialization sent to the embedded chart.
        # Live feed remains unchanged; only redundant UI payload writes are coalesced.
        self._last_draw_at=0.0; self._draw_pending=False; self._full_pending=True; self._base_seq=0; self._base_key=None; self._base_last=None; self._delta_payload=None
        self.bind('<Destroy>',self.cleanup,add='+'); self.after(400,self.poll)
    def cleanup(self,e=None):
        if e is not None and e.widget is not self:return
        if getattr(self.app,'_fullscreen_chart',None) and self.app._fullscreen_chart[1]==self.hwnd:self.app._fullscreen_exit()
        _stop_helper(self.proc); self.proc=None; self.hwnd=None; self.payload=None; self._full_pending=True; self._base_key=None
    def reset(self,keep_horizontal=False):
        if self.folder:(self.folder/'reset').touch()
    def poll(self):
        try:
            if not self.winfo_exists():return
            visible=self.winfo_ismapped()
            if visible and self.data and self.proc is None and not self.failed and time.monotonic()>=self._retry_at:
                if os.name!='nt':raise RuntimeError('Требуется Windows / WebView2')
                import tempfile
                base=APP_DATA_DIR/'chart_temp'
                base.mkdir(parents=True,exist_ok=True)
                self.folder=Path(tempfile.mkdtemp(prefix='activity_crypto_tv_',dir=base))
                self.title='ACTIVITY_CRYPTO_'+self.folder.name
                args, env = _helper_command('--tv-helper',str(self.folder),self.title,str(os.getpid()),'crypto')
                self.proc=_start_helper(args,env=env,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
                self.draw()
            if self.proc:
                if self.proc.poll() is not None or (self.folder/'error').exists():
                    raise RuntimeError((self.folder/'error').read_text(encoding='utf-8') if (self.folder/'error').exists() else 'WebView2 завершён')
                u=ctypes.windll.user32; H=ctypes.wintypes.HWND
                u.FindWindowW.argtypes=[ctypes.c_wchar_p,ctypes.c_wchar_p]; u.FindWindowW.restype=H
                u.ShowWindow.argtypes=[H,ctypes.c_int]; u.SetWindowPos.argtypes=[H,H,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.wintypes.UINT]
                if not self.hwnd and (self.folder/'ready').exists():
                    hwnd=u.FindWindowW(None,self.title)
                    if hwnd:
                        get=getattr(u,'GetWindowLongPtrW',u.GetWindowLongW); set_=getattr(u,'SetWindowLongPtrW',u.SetWindowLongW)
                        get.argtypes=[H,ctypes.c_int]; get.restype=ctypes.c_ssize_t; set_.argtypes=[H,ctypes.c_int,ctypes.c_ssize_t]
                        u.SetParent.argtypes=[H,H]; u.SetParent.restype=H
                        set_(hwnd,-16,(get(hwnd,-16)|0x40000000)&~0x80cf0000); u.SetParent(hwnd,self.host.winfo_id()); self.hwnd=hwnd; self.notice.place_forget()
                if self.hwnd:
                    self.app._fullscreen_request(self.folder,self.host,self.hwnd)
                    if self.app._fullscreen_resize(self.host,self.hwnd):
                        self._native_chart_state=None
                        self.after(400,self.poll); return
                    state=(self.hwnd,bool(visible),self.host.winfo_width(),self.host.winfo_height())
                    if state!=getattr(self,'_native_chart_state',None):
                        u.ShowWindow(self.hwnd,8 if visible else 0)
                        if visible:u.SetWindowPos(self.hwnd,None,0,0,max(1,state[2]),max(1,state[3]),0x34)
                        self._native_chart_state=state
                # If data changed while this chart was on a hidden tab, send one
                # coalesced update as soon as the chart becomes visible again.
                if visible and self._draw_pending:
                    self.draw(live_only=not self._full_pending)
                req=self.folder/'history.json'
                if req.exists():
                    try:
                        wanted=json.loads(req.read_text(encoding='utf-8')); req.unlink()
                    except (PermissionError, FileNotFoundError):
                        wanted=None
                    if wanted==[self.symbol,self.tf]:self.more_history()
        except Exception as e:
            self.cleanup(); self.proc=None
            self._retry_count+=1
            self.failed=self._retry_count>3
            self._retry_at=time.monotonic()+2*self._retry_count
            self.notice.configure(text=('График: '+str(e)[:150]) if self.failed else 'Повторная загрузка графика…'); self.notice.place(relx=.5,rely=.5,anchor='center')
        self.after(400,self.poll)
    def draw(self,live_only=False):
        if not live_only:self._full_pending=True
        if self.row:
            sym,ch,count,price,vol,imp=self.row
            rv=self.app.rvol_scores.get(sym); self.header.configure(text=sym,fg=FG); self.header_change.configure(text=f'{ch:+.2f}%',fg=UP if ch>=0 else DOWN); self.header_stats.configure(text=f'  | {count:,} сделок'+(f' | RVOL ×{rv:.1f}' if rv is not None else ''))
        if not self.proc or not self.folder:return
        try:
            if not self.winfo_ismapped():
                self._draw_pending=True
                return
        except tk.TclError:
            return
        now=time.monotonic()
        # The feed still receives updates every 200 ms. Coalesce expensive
        # full-candle JSON serialization/file writes to at most ~2 per second.
        if now-self._last_draw_at < 0.5:
            self._draw_pending=True
            return
        started=time.perf_counter()
        key=(self.symbol,self.tf)
        def bar(k):
            o,h,l,c,v=map(float,k[1:6]); mark=self.app.volume_marks.get(self.symbol,{}).get(int(k[0])) if self.tf=='5m' else None
            return dict(time=int(k[0])//1000,open=o,high=h,low=l,close=c,volume=v,regular=True,volumeColor=(DOWN if mark>=5 else '#ff963f' if mark>=3 else '#e5b64e') if mark is not None else None)
        delta=not self._full_pending and self.data and self._base_key==key and self._base_last==self.data[-1][0]
        try:
            if delta:
                payload=json.dumps(dict(base=self._base_seq,key=key,bar=bar(self.data[-1])),allow_nan=False)
                if payload!=self._delta_payload:
                    tmp=self.folder/'live.tmp'; tmp.write_text(payload,encoding='utf-8'); tmp.replace(self.folder/'live.json'); self._delta_payload=payload
            else:
                bars=[bar(k) for k in self.data]
                self._base_seq+=1
                payload=json.dumps(dict(key=key,bars=bars,vwap=[],levels=[],base=self._base_seq),allow_nan=False)
                tmp=self.folder/'data.tmp'; tmp.write_text(payload,encoding='utf-8'); tmp.replace(self.folder/'data.json'); self.payload=payload
                self._base_key=key; self._base_last=self.data[-1][0] if self.data else None; self._delta_payload=None; self._full_pending=False
        except PermissionError:
            self._draw_pending=True
            return
        self._last_draw_at=now
        self._draw_pending=False
        if now-getattr(self,"_perf_last",0)>5:
            self._perf_last=now; crypto_perf("Chart prepare",started,f"{self.symbol} {self.tf} bars={1 if delta else len(self.data)}")
    def update_data(self,row,data,error):
        if data and data is not self.data:
            last=self.data[-1][0] if self.data else None
            merged={k[0]:k for k in self.data}
            merged.update({k[0]:k for k in data})
            if last is not None and last>=data[-1][0]:
                for k in self.data:
                    if k[0]>=data[-1][0]:merged[k[0]]=k
            self.data=sorted(merged.values(),key=lambda k:k[0])[-MAX_HISTORY:]
            if last is not None:self.shift_view(sum(k[0]>last for k in self.data))
        self.row=row; self.error=error; self.draw()
    def shift_view(self,added):
        limit=max(0,len(self.data)-min(self.n or 120,len(self.data)))
        if self.offset:self.offset=min(limit,self.offset+added)
        if self.drag and added:
            x,y,offset,lo,hi,step,height=self.drag
            self.drag=(x,y,min(limit,offset+added),lo,hi,step,height)
    def more_history(self):
        if not self.data or self.history_busy or self.history_done or len(self.data)>=MAX_HISTORY or time.monotonic()<self.history_retry:return
        self.history_busy=True
        oldest=self.data[0][0]; count=min(1500 if self.tf=='1d' else HISTORY_BATCH,MAX_HISTORY-len(self.data))
        self.app.history_pool.submit(self.history_worker,(self.symbol,self.tf),oldest,count)
    def history_worker(self,key,oldest,count):
        try:
            data,done=crypto_cached_history(key,oldest,count)
            self.app.history_q.put((self,key,oldest,count,data,None,done))
        except Exception as e:self.app.history_q.put((self,key,oldest,count,[],str(e),False))
    def history_result(self,oldest,count,data,error,done):
        self.history_busy=False
        if error:
            self.history_retry=time.monotonic()+2; self.app.status.set('Ошибка загрузки истории: '+error); self.draw(); return
        older=[k for k in data if k[0]<oldest]
        merged={k[0]:k for k in older}; merged.update({k[0]:k for k in self.data})
        self.data=sorted(merged.values(),key=lambda k:k[0])[-MAX_HISTORY:]
        self.history_done=done
        self.draw()
    def live(self,updates):
        if not self.data:return
        last=self.data[-1][0]; tail=[k for ts,k in sorted(updates.items()) if ts>=last]
        if not tail:return
        if len(tail)==1 and tail[0]==self.data[-1]:return
        replace=tail[0][0]==last
        added=len(tail)-int(replace)
        self.data=(self.data[:-1] if replace else self.data)+tail
        if len(self.data)>MAX_HISTORY:self.data=self.data[-MAX_HISTORY:]
        self.shift_view(added)
        self.draw(live_only=not added)

class FlatTabs(tk.Frame):
    def __init__(self,parent):
        super().__init__(parent,bg=BG,bd=0,highlightthickness=0)
        self.bar=tk.Frame(self,bg=BG); self.bar.pack(fill='x')
        tk.Frame(self,bg=GRID,height=1).pack(fill='x')
        self.body=tk.Frame(self,bg=BG); self.body.pack(fill='both',expand=True)
        self.items=[]; self.current=0; self.callback=None
        self.selection=tk.IntVar(master=self,value=0)
    def add(self,frame,text):
        i=len(self.items)
        width=max(100,tkfont.Font(font=('Segoe UI',10,'bold')).measure(text)+24)
        button=USControl(self.bar,text=text,width=width,height=28,variable=self.selection,
                         value=i,kind='layout',command=lambda:self.select(i))
        button.pack(side='left',padx=(3,0),pady=2)
        self.items.append((frame,button)); self.paint()
        if i==0:frame.pack(fill='both',expand=True)
    def paint(self):
        self.selection.set(self.current)
    def select(self,i):
        if i==self.current:return
        self.items[self.current][0].pack_forget(); self.current=i; self.items[i][0].pack(fill='both',expand=True); self.paint()
        if self.callback:self.callback(None)
    def index(self,which):return self.current
    def bind(self,sequence=None,func=None,add=None):
        if sequence=='<<NotebookTabChanged>>':self.callback=func
        else:return super().bind(sequence,func,add)

CHART_HTML = '<!doctype html>\n<html lang="ru">\n<head>\n<meta charset="utf-8">\n<meta name="viewport" content="width=device-width, initial-scale=1">\n<title>Activity Scanner — US Charts</title>\n<style>\n:root{color-scheme:dark;--bg:#0b1017;--panel:#111923;--line:#263342;--text:#eef3fa;--muted:#858b99;--blue:#55aaff;--green:#00c9a7}\n*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:13px "Segoe UI",Arial,sans-serif}\nheader{height:54px;background:#090e15;border-bottom:1px solid #263342;display:flex;align-items:center;padding:0 16px;gap:14px}\n.brand{font-weight:700;color:#e5b64e;letter-spacing:.5px}.status{margin-left:auto;color:#e5b64e;font-size:11px}\nmain{height:calc(100vh - 54px);display:flex;flex-direction:column;padding:10px;gap:8px}\n.toolbar{display:flex;align-items:center;gap:8px;flex-wrap:wrap;background:var(--panel);padding:9px;border:1px solid var(--line);border-radius:6px}\ninput{background:#0b1017;color:var(--text);border:1px solid #3a4150;border-radius:4px;padding:7px 9px;width:110px;text-transform:uppercase}#apiKey,#connect{display:none!important}\nbutton{background:#252b38;color:var(--text);border:1px solid #343c4d;border-radius:4px;padding:7px 11px;cursor:pointer}\nbutton:hover{border-color:var(--blue)}button.active{background:#234675;color:#9bc4ff;border-color:#416b9e}\n#chart-wrap{position:relative;flex:1;min-height:320px;background:#0b1017;border:1px solid var(--line);border-radius:6px;overflow:hidden}\n#chart{position:absolute;inset:0}\n#empty{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;text-align:center;pointer-events:none;color:var(--muted);line-height:1.7}\n#empty strong{display:block;color:#c5cad4;font-size:16px;margin-bottom:5px}\nfooter{color:var(--muted);font-size:11px;padding:0 3px}\n</style>\n<script src="https://unpkg.com/lightweight-charts@5.0.8/dist/lightweight-charts.standalone.production.js"></script>\n</head>\n<body>\n<header><span class="brand">ACTIVITY SCANNER</span><span>US STOCK CHARTS</span><span class="status" id="status">DATA FEED: FINNHUB DISABLED</span></header>\n<main>\n <div class="toolbar">\n  <input id="symbol" value="AAPL" aria-label="Тикер" placeholder="Тикер">\n  <button id="load">Открыть тикер</button>\n  <input id="apiKey" type="password" placeholder="Live feed disabled" aria-label="Live feed disabled" style="width:190px;text-transform:none">\n  <button id="connect">Подключить поток</button>\n  <span style="width:1px;height:24px;background:#344456"></span>\n  <button class="tf active" data-tf="5m">5м</button><button class="tf" data-tf="1m">1м</button>\n  <button class="tf" data-tf="15m">15м</button><button class="tf" data-tf="30m">30м</button>\n  <button class="tf" data-tf="1h">1ч</button><button class="tf" data-tf="1d">1Д</button>\n  <span style="margin-left:auto;color:#858b99">Свечи · объёмы · ценовая шкала</span>\n </div>\n <div id="chart-wrap"><div id="chart"></div><div id="empty"><div><strong>Ожидание реальных сделок</strong>Модуль live-графика ожидает отдельный локальный мост Moomoo OpenD.<br>Finnhub отключён и не используется.</div></div></div>\n <footer>Источник котировок сканера: Moomoo OpenD · локальный порт 11111</footer>\n</main>\n<script>\nconst host=document.getElementById(\'chart\');\nconst chart=LightweightCharts.createChart(host,{\n width:host.clientWidth,height:host.clientHeight,\n layout:{background:{type:\'solid\',color:\'#0b1017\'},textColor:\'#eef3fa\',fontFamily:\'Segoe UI,Arial\',fontSize:12},\n grid:{vertLines:{visible:false},horzLines:{visible:false}},\n rightPriceScale:{borderColor:\'#344456\'},timeScale:{borderColor:\'#344456\',timeVisible:true,secondsVisible:false},\n crosshair:{mode:LightweightCharts.CrosshairMode.Normal},\n});\nconst candles=chart.addSeries(LightweightCharts.CandlestickSeries,{\n upColor:\'#00c9a7\',downColor:\'#f05260\',borderUpColor:\'#00c9a7\',borderDownColor:\'#f05260\',\n wickUpColor:\'#00c9a7\',wickDownColor:\'#f05260\'\n});\nconst volumes=chart.addSeries(LightweightCharts.HistogramSeries,{\n priceFormat:{type:\'volume\'},priceScaleId:\'volume\'\n});\nchart.priceScale(\'volume\').applyOptions({scaleMargins:{top:0.82,bottom:0},visible:false});\nnew ResizeObserver(()=>chart.applyOptions({width:host.clientWidth,height:host.clientHeight})).observe(host);\nlet socket=null, activeSymbol=\'AAPL\', currentTf=\'5m\', trades=[], connected=false, didFit=false;\nconst statusEl=document.getElementById(\'status\'), emptyEl=document.getElementById(\'empty\');\nconst keyInput=document.getElementById(\'apiKey\');\nkeyInput.value=localStorage.getItem(\'finnhub_api_key\')||\'\';\nfunction intervalSeconds(tf){return ({\'1m\':60,\'5m\':300,\'15m\':900,\'30m\':1800,\'1h\':3600,\'1d\':86400})[tf]||300}\nfunction setStatus(text,color=\'#e5b64e\'){statusEl.textContent=text;statusEl.style.color=color}\nfunction buildBars(){\n const sec=intervalSeconds(currentTf), map=new Map();\n for(const tr of trades){const t=Math.floor(tr.t/1000/sec)*sec;let b=map.get(t);\n  if(!b)map.set(t,{time:t,open:tr.p,high:tr.p,low:tr.p,close:tr.p,volume:tr.v});\n  else{b.high=Math.max(b.high,tr.p);b.low=Math.min(b.low,tr.p);b.close=tr.p;b.volume+=tr.v;}\n }\n const bars=[...map.values()].sort((a,b)=>a.time-b.time);\n candles.setData(bars.map(({time,open,high,low,close})=>({time,open,high,low,close})));\n volumes.setData(bars.map(({time,volume,close})=>({time,value:volume,color:\'#00c9a7\'})));\n if(bars.length){if(!didFit){chart.timeScale().fitContent();didFit=true;}emptyEl.style.display=\'none\';}\n}\nfunction disconnect(){if(socket){try{socket.send(JSON.stringify({type:\'unsubscribe\',symbol:activeSymbol}));socket.close();}catch(e){}socket=null;}connected=false;}\nfunction connect(){\n const key=keyInput.value.trim(); if(!key){setStatus(\'НУЖЕН API KEY\');keyInput.focus();return;}\n const sym=document.getElementById(\'symbol\').value.trim().toUpperCase();if(!sym){setStatus(\'ВВЕДИ ТИКЕР\');return;}\n disconnect();activeSymbol=sym;trades=[];didFit=false;candles.setData([]);volumes.setData([]);emptyEl.style.display=\'flex\';\n localStorage.setItem(\'finnhub_api_key\',key);setStatus(\'ПОДКЛЮЧЕНИЕ…\');\n try{socket=new WebSocket(\'wss://ws.finnhub.io?token=\'+encodeURIComponent(key));\n socket.onopen=()=>{connected=true;socket.send(JSON.stringify({type:\'subscribe\',symbol:activeSymbol}));setStatus(\'LIVE · \'+activeSymbol,\'#00c9a7\');};\n socket.onmessage=(event)=>{let msg;try{msg=JSON.parse(event.data)}catch(e){return;}\n  if(msg.type===\'trade\'&&Array.isArray(msg.data)){\n   const batch=msg.data.filter(x=>x.s===activeSymbol&&Number.isFinite(+x.p)&&Number.isFinite(+x.t)).map(x=>({p:+x.p,t:+x.t,v:+x.v||0})).sort((a,b)=>a.t-b.t);\n   if(!batch.length)return;trades.push(...batch);if(trades.length>30000)trades=trades.slice(-30000);buildBars();\n  } else if(msg.type===\'error\'){setStatus(\'ОШИБКА API · проверь ключ\',\'#f05260\');}\n };\n socket.onerror=()=>setStatus(\'ОШИБКА WEBSOCKET · проверь сеть/ключ\',\'#f05260\');\n socket.onclose=()=>{connected=false;setStatus(\'ПОТОК ОТКЛЮЧЁН\');};\n }catch(e){setStatus(\'ОШИБКА: \'+e.message,\'#f05260\');}\n}\ndocument.getElementById(\'connect\').onclick=connect;\ndocument.getElementById(\'load\').onclick=()=>{const v=document.getElementById(\'symbol\').value.trim().toUpperCase();if(!v)return;activeSymbol=v;document.title=\'Activity Scanner — \'+v;if(connected)connect();};\ndocument.getElementById(\'symbol\').addEventListener(\'keydown\',e=>{if(e.key===\'Enter\')document.getElementById(\'load\').click()});\ndocument.querySelectorAll(\'.tf\').forEach(b=>b.onclick=()=>{document.querySelectorAll(\'.tf\').forEach(x=>x.classList.remove(\'active\'));b.classList.add(\'active\');currentTf=b.dataset.tf;didFit=false;buildBars();});\n</script>\n</body></html>'


def classify_gap_catalyst(headline, published_ts, now=None):
    """Heuristic: marks a possible premarket catalyst, never claims causation."""
    from zoneinfo import ZoneInfo
    text = str(headline or '').casefold()
    ny = ZoneInfo('America/New_York')
    now = now or datetime.now(ny)
    open_dt = now.replace(hour=9, minute=30, second=0, microsecond=0)
    prior = open_dt.date() - timedelta(days=1)
    while prior.weekday() >= 5:
        prior -= timedelta(days=1)
    prior_close = datetime(prior.year, prior.month, prior.day, 16, 0, tzinfo=ny)
    try:
        published = datetime.fromtimestamp(int(published_ts or 0), ny)
    except Exception:
        return ('Не оценено', 'unknown', 0)
    if not (prior_close.timestamp() <= published.timestamp() <= open_dt.timestamp()):
        return ('Вне окна гэпа', 'outside', 0)
    strong = ('earnings beat','beats estimates','record revenue','raises guidance','raised guidance','guidance raised','acquisition','merger','buyout','takeover','fda approval','approved by fda','clinical trial','phase 3','банкротство','одобрение fda','поглощение','приобретает','слияние','рекордная выручка','повысила прогноз','повысил прогноз','превысила ожидания','превысил ожидания','сильная отчетность','сильные результаты')
    negative = ('misses estimates','earnings miss','cuts guidance','cut guidance','lowers guidance','offering','share offering','stock offering','sec investigation','fraud investigation','bankruptcy','going concern','default','recall','downgrade','понизила прогноз','понизил прогноз','снизила прогноз','снизил прогноз','не оправдала ожиданий','не оправдал ожиданий','допэмиссия','размещение акций','расследование sec','дефолт','отзыв продукции','понижение рейтинга')
    medium = ('contract','partnership','order','launch','product launch','price target','analyst upgrade','analyst downgrade','dividend','buyback','repurchase','lawsuit','судебный иск','контракт','партнерство','партнёрство','заказ','запуск продукта','новый продукт','целевую цену','повысил рейтинг','понизил рейтинг','дивиден','обратный выкуп','иск против')
    pos = any(w in text for w in strong)
    neg = any(w in text for w in negative)
    if pos or neg:
        direction = 'смешанный' if pos and neg else 'позитивный' if pos else 'негативный'
        return (f'Сильный · {direction}', 'strong', 3)
    if any(w in text for w in medium):
        return ('Средний · событие', 'medium', 2)
    return ('Слабый / неясный', 'weak', 1)

class App:
    def _finviz_urls(self):
        common = ["geo_usa", "sh_price_o5", "sh_avgvol_o500", "sh_relvol_o2"]
        up = "https://finviz.com/screener.ashx?v=111&f=" + ",".join(common + ["ta_gap_u3"]) + "&o=-volume"
        down = "https://finviz.com/screener.ashx?v=111&f=" + ",".join(common + ["ta_gap_d3"]) + "&o=-volume"
        return up, down

    def _write_finviz_embed_helper(self):
        helper = Path(__file__).resolve().with_name("finviz_embedded.py")
        up_url, down_url = self._finviz_urls()
        code = 'import webview, json, time, threading, os, sys\nfrom pathlib import Path\nprofile = Path(os.environ.get(\'LOCALAPPDATA\', str(Path.home()))) / \'ActivityScanner\' / \'FinvizProfile\'\nprofile.mkdir(parents=True, exist_ok=True)\noutput = profile.parent / \'finviz_live_symbols.json\'\nwindows = {}\nhelper_pid = os.getppid() if getattr(sys, \'frozen\', False) else os.getpid()\nJS = "(() => {const valid=t=>/^[A-Z][A-Z0-9.\\\\-]{0,9}$/.test(t);const symbols=[];const docs=[document];for(let i=0;i<docs.length;i++){for(const frame of docs[i].querySelectorAll(\'iframe\')){try{if(frame.contentDocument&&!docs.includes(frame.contentDocument))docs.push(frame.contentDocument)}catch(e){}}}for(const d of docs){for(const row of d.querySelectorAll(\'tr,[role=row]\')){const cells=Array.from(row.children).filter(c=>c.matches(\'td,th,[role=cell],[role=gridcell]\'));if(cells.length<4||!/^\\\\d+$/.test(cells[0].innerText.trim()))continue;for(const cell of cells.slice(1,4)){const a=Array.from(cell.querySelectorAll(\'a\')).find(a=>valid(a.innerText.trim()));if(a){symbols.push(a.innerText.trim());break}const t=cell.innerText.trim();if(valid(t)){symbols.push(t);break}}}if(!symbols.length){for(const a of d.querySelectorAll(\'a[href]\')){try{const u=new URL(a.href,d.baseURI);const t=u.searchParams.get(\'t\');if(t&&valid(t)&&a.innerText.trim()===t&&(/quote(?:\\\\.ashx)?$/i.test(u.pathname)||a.className.toString().includes(\'ticker\')))symbols.push(t)}catch(e){}}}}const records={};for(const d of docs){for(const table of d.querySelectorAll(\'table,[role=grid]\')){const rows=Array.from(table.querySelectorAll(\'tr,[role=row]\'));const cells=r=>Array.from(r.children).map(c=>(c.innerText||\'\').trim());const header=rows.find(r=>cells(r).some(x=>x.toLowerCase()===\'ticker\')&&cells(r).some(x=>x.toLowerCase()===\'price\'));if(!header)continue;const names=cells(header).map(x=>x.toLowerCase());for(const row of rows){const v=cells(row);const ticker=v[names.indexOf(\'ticker\')];if(!ticker||!valid(ticker)||!symbols.includes(ticker))continue;const get=(...keys)=>{const j=names.findIndex(n=>keys.includes(n));return j<0?\'\':v[j]||\'\'};records[ticker]={price:get(\'price\'),gap:get(\'gap\',\'gap %\'),change:get(\'change\',\'change %\'),volume:get(\'volume\')};}}}return JSON.stringify({symbols:[...new Set(symbols)],records,ready:symbols.length>0||docs.some(d=>/no stocks|no results|\\\\b0 total\\\\b/i.test(d.body?.innerText||\'\')),error:symbols.length?\'\':\'rows not detected; \'+docs.map(d=>\'rows=\'+d.querySelectorAll(\'tr,[role=row]\').length+\', links=\'+d.querySelectorAll(\'a\').length).join(\'; \')});})()"\nALIGN_JS = "(() => {\\nif (!location.pathname.includes(\'screener.ashx\')) return false;\\nconst norm=e=>(e.innerText||\'\').trim().toLowerCase();\\nconst state=window.__activityAlign||(window.__activityAlign={done:false,stable:0,last:null,user:false});\\nif (!state.bound) {state.bound=true; for(const event of [\'wheel\',\'touchstart\',\'pointerdown\',\'keydown\']) window.addEventListener(event,()=>{state.user=true},{capture:true,passive:true});}\\nif(state.done||state.user) return true;\\nconst rows=Array.from(document.querySelectorAll(\'tr,[role=row]\'));\\nfor(const row of rows){\\n const names=Array.from(row.children).map(norm);\\n if(!names.some(t=>/^ticker$/.test(t))||!names.some(t=>/\\\\bvolume\\\\b/.test(t))||!names.some(t=>/^price$/.test(t))) continue;\\n if(!row.getBoundingClientRect().height) continue;\\n const table=row.closest(\'table,[role=grid]\');\\n if(!table||!Array.from(table.querySelectorAll(\'tr,[role=row]\')).some(r=>/^\\\\d+$/.test(norm(r.firstElementChild||r)))) continue;\\n row.scrollIntoView({block:\'start\',inline:\'nearest\',behavior:\'auto\'});\\n const rect=row.getBoundingClientRect(); const pos=Math.round(rect.top+window.scrollY);\\n state.stable=(state.last===pos && Math.abs(rect.top)<8)?state.stable+1:0; state.last=pos;\\n if(state.stable>=5) state.done=true;\\n return state.done;\\n}\\nreturn false;\\n})()"\npages = {}\npages_lock = threading.Lock()\nlog_lock = threading.Lock()\ndef log_state(direction, state):\n    try:\n        with log_lock:\n            with (profile.parent / \'finviz_v296_9.log\').open(\'a\', encoding=\'utf-8\') as f:\n                f.write(time.strftime(\'%Y-%m-%d %H:%M:%S\') + \' pid=\' + str(helper_pid) + \' \' + direction + \' \' + state + \'\\n\')\n    except OSError:\n        pass\n\ndef poll_page(direction, window):\n    request = profile.parent / (\'finviz_refresh_\' + direction + \'.json\')\n    seen = None\n    last_navigation = time.monotonic()\n    pending = False\n    retried = False\n    last_state = None\n    def publish(page, state):\n        nonlocal last_state\n        with pages_lock:\n            pages[direction] = dict(page, checked_at=time.time())\n        if state != last_state:\n            log_state(direction, state)\n            last_state = state\n    def navigate(reason, keep_url=False):\n        nonlocal last_navigation, pending\n        last_navigation = time.monotonic()\n        pending = True\n        publish({\'ready\':False, \'error\':reason}, reason)\n        if keep_url and window.events.loaded.is_set():\n            try:\n                window.evaluate_js("(() => { setTimeout(() => location.reload(), 250); return true; })()")\n                return\n            except Exception:\n                pass\n        window.load_url(defaults[direction])\n    while True:\n        try:\n            try:\n                cmd = json.loads(request.read_text(encoding=\'utf-8\'))\n                token = cmd.get(\'token\') if cmd.get(\'pid\') == helper_pid else None\n            except (OSError, ValueError):\n                token = None\n            now = time.monotonic()\n            if token is not None and token != seen:\n                seen = token\n                retried = False\n                navigate(\'manual refresh\', keep_url=True)\n            elif pending and now-last_navigation < 3:\n                pass\n            elif not window.events.loaded.is_set():\n                publish({\'ready\':False,\'error\':\'waiting for page load\'}, \'waiting for page load\')\n                if not retried and now-last_navigation >= 25:\n                    retried = True\n                    navigate(\'automatic retry: page not loaded\')\n            else:\n                pending = False\n                result = window.evaluate_js(JS)\n                for _ in range(2):\n                    if isinstance(result, str):\n                        result = json.loads(result)\n                if isinstance(result, dict):\n                    if result.get(\'ready\'):\n                        publish(result, \'ready\')\n                    else:\n                        probe = window.evaluate_js("(() => ({blank: !document.body || (!document.body.innerText.trim() && !document.querySelector(\'table,iframe,canvas,video\')) || location.href === \'about:blank\'}))()")\n                        if isinstance(probe, str):\n                            probe = json.loads(probe)\n                        blank = isinstance(probe, dict) and probe.get(\'blank\')\n                        publish(result, \'blank document\' if blank else \'loaded; rows not detected\')\n                        if blank and not retried and now-last_navigation >= 25:\n                            retried = True\n                            navigate(\'automatic retry: blank page\')\n                else:\n                    publish({\'ready\':False,\'error\':\'invalid page result\'}, \'invalid page result\')\n        except Exception as e:\n            publish({\'ready\':False,\'error\':str(e)[:150]}, \'error: \' + str(e)[:150])\n        time.sleep(2)\n\ndef poll():\n    for direction, window in windows.items():\n        threading.Thread(target=poll_page,args=(direction,window),name=\'Finviz-\'+direction,daemon=True).start()\n    while True:\n        try:\n            now = time.time()\n            with pages_lock:\n                snapshot = {d: dict(p) for d,p in pages.items()}\n            for d in windows:\n                if d not in snapshot or now-snapshot[d].get(\'checked_at\',0)>15:\n                    snapshot[d] = {\'ready\':False,\'error\':\'waiting for browser response\'}\n            tmp=output.with_suffix(\'.tmp\')\n            tmp.write_text(json.dumps({\'time\':now,\'pages\':snapshot,\'pid\':helper_pid}),encoding=\'utf-8\')\n            tmp.replace(output)\n        except OSError:\n            pass\n        time.sleep(2)\n'
        code += f"\nwindows['up'] = webview.create_window('ACTIVITY_FINVIZ_GAP_UP', {up_url!r}, width=1000, height=800, min_size=(350,300), hidden=True)\n"
        code += f"windows['down'] = webview.create_window('ACTIVITY_FINVIZ_GAP_DOWN', {down_url!r}, width=1000, height=800, min_size=(350,300), hidden=True)\n"
        code += f"defaults = {{'up': {up_url!r}, 'down': {down_url!r}}}\n"
        code += "webview.start(poll, gui='edgechromium', private_mode=False, storage_path=str(profile))\n"
        helper.write_text(code, encoding='utf-8')
        return helper

    def _refresh_finviz_page(self, direction=None):
        process=getattr(self,'_finviz_process',None)
        if process is None or process.poll() is not None:
            self.open_finviz_pair()
            return
        directions=(direction,) if direction else ('up','down')
        try:
            for d in directions:
                path=APP_DATA_DIR / ('finviz_refresh_'+d+'.json')
                path.parent.mkdir(parents=True,exist_ok=True)
                tmp=path.with_suffix('.tmp')
                tmp.write_text(json.dumps({'pid':process.pid,'token':time.time_ns()}),encoding='utf-8')
                tmp.replace(path)
            title=direction.upper() if direction else 'GAP UP + GAP DOWN'
            self.us_finviz_status.configure(text=f'Finviz {title}: запрос обновления отправлен',fg='#e5b64e')
            self._poll_finviz_embed()
        except OSError as exc:
            self.us_finviz_status.configure(text=f'Ошибка обновления: {exc}',fg='#f05260')

    def _finviz_helper_process_ids(self):
        """Return the helper process and its descendants (PyInstaller one-file spawns a child)."""
        process = getattr(self, "_finviz_process", None)
        if process is None:
            return set()
        root_pid = int(process.pid)
        if os.name != 'nt':
            return {root_pid}
        try:
            kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
            DWORD = ctypes.wintypes.DWORD
            class PROCESSENTRY32W(ctypes.Structure):
                _fields_ = [
                    ('dwSize', DWORD), ('cntUsage', DWORD), ('th32ProcessID', DWORD),
                    ('th32DefaultHeapID', ctypes.c_size_t), ('th32ModuleID', DWORD),
                    ('cntThreads', DWORD), ('th32ParentProcessID', DWORD),
                    ('pcPriClassBase', ctypes.c_long), ('dwFlags', DWORD),
                    ('szExeFile', ctypes.c_wchar * 260),
                ]
            kernel32.CreateToolhelp32Snapshot.argtypes = [DWORD, DWORD]
            kernel32.CreateToolhelp32Snapshot.restype = ctypes.wintypes.HANDLE
            kernel32.Process32FirstW.argtypes = [ctypes.wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
            kernel32.Process32FirstW.restype = ctypes.wintypes.BOOL
            kernel32.Process32NextW.argtypes = [ctypes.wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
            kernel32.Process32NextW.restype = ctypes.wintypes.BOOL
            kernel32.CloseHandle.argtypes = [ctypes.wintypes.HANDLE]
            kernel32.CloseHandle.restype = ctypes.wintypes.BOOL
            snapshot = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
            invalid = ctypes.wintypes.HANDLE(-1).value
            if snapshot == invalid:
                return {root_pid}
            parent_by_pid = {}
            try:
                entry = PROCESSENTRY32W()
                entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
                ok = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
                while ok:
                    parent_by_pid[int(entry.th32ProcessID)] = int(entry.th32ParentProcessID)
                    ok = kernel32.Process32NextW(snapshot, ctypes.byref(entry))
            finally:
                kernel32.CloseHandle(snapshot)
            allowed = {root_pid}
            changed = True
            while changed:
                changed = False
                for pid, parent_pid in parent_by_pid.items():
                    if parent_pid in allowed and pid not in allowed:
                        allowed.add(pid)
                        changed = True
            return allowed
        except Exception:
            return {root_pid}

    def _find_child_window(self, title):
        if os.name != 'nt':
            return None
        process = getattr(self, "_finviz_process", None)
        if process is None:
            return None
        allowed_pids = self._finviz_helper_process_ids()
        user32 = ctypes.windll.user32
        hwnd_type = ctypes.wintypes.HWND
        user32.GetWindowThreadProcessId.argtypes = [hwnd_type, ctypes.POINTER(ctypes.wintypes.DWORD)]
        user32.GetWindowThreadProcessId.restype = ctypes.wintypes.DWORD
        user32.IsWindow.argtypes = [hwnd_type]
        user32.IsWindow.restype = ctypes.wintypes.BOOL
        user32.GetWindowTextLengthW.argtypes = [hwnd_type]
        user32.GetWindowTextLengthW.restype = ctypes.c_int
        user32.GetWindowTextW.argtypes = [hwnd_type, ctypes.wintypes.LPWSTR, ctypes.c_int]
        user32.GetWindowTextW.restype = ctypes.c_int
        found = []
        EnumWindowsProc = ctypes.WINFUNCTYPE(ctypes.wintypes.BOOL, hwnd_type, ctypes.wintypes.LPARAM)
        user32.EnumWindows.argtypes = [EnumWindowsProc, ctypes.wintypes.LPARAM]
        user32.EnumWindows.restype = ctypes.wintypes.BOOL
        wanted = title.casefold()
        def callback(hwnd, _):
            if not user32.IsWindow(hwnd):
                return True
            process_id = ctypes.wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(process_id))
            if process_id.value not in allowed_pids:
                return True
            length = user32.GetWindowTextLengthW(hwnd)
            buf = ctypes.create_unicode_buffer(max(2, length + 2))
            user32.GetWindowTextW(hwnd, buf, len(buf))
            if wanted in buf.value.casefold():
                found.append(hwnd)
            return True
        user32.EnumWindows(EnumWindowsProc(callback), 0)
        return found[0] if found else None

    def _attach_finviz_window(self, direction):
        if os.name != 'nt' or direction not in self.finviz_hosts:
            return False
        title = 'ACTIVITY_FINVIZ_GAP_UP' if direction == 'up' else 'ACTIVITY_FINVIZ_GAP_DOWN'
        hwnd = self._find_child_window(title)
        if not hwnd:
            return False
        try:
            host = self.finviz_hosts[direction]
            host.update_idletasks()
            user32 = ctypes.windll.user32
            GWL_STYLE = -16
            WS_CHILD, WS_VISIBLE, WS_POPUP = 0x40000000, 0x10000000, 0x80000000
            remove = 0x00C00000 | 0x00040000 | 0x00020000 | 0x00010000 | 0x00080000
            hwnd_type = ctypes.wintypes.HWND
            get_long = getattr(user32, 'GetWindowLongPtrW', user32.GetWindowLongW)
            set_long = getattr(user32, 'SetWindowLongPtrW', user32.SetWindowLongW)
            get_long.argtypes = [hwnd_type, ctypes.c_int]
            get_long.restype = ctypes.c_ssize_t
            set_long.argtypes = [hwnd_type, ctypes.c_int, ctypes.c_ssize_t]
            set_long.restype = ctypes.c_ssize_t
            user32.SetParent.argtypes = [hwnd_type, hwnd_type]
            user32.SetParent.restype = hwnd_type
            style = get_long(hwnd, GWL_STYLE)
            # Convert the native WebView top-level window to a child before reparenting.
            set_long(hwnd, GWL_STYLE, (style | WS_CHILD | WS_VISIBLE) & ~(WS_POPUP | remove))
            ctypes.set_last_error(0)
            previous_parent = user32.SetParent(hwnd, hwnd_type(host.winfo_id()))
            parent_error = ctypes.get_last_error()
            if not previous_parent and parent_error:
                raise ctypes.WinError(parent_error)
            self.finviz_hwnds[direction] = hwnd
            self._resize_finviz_window(direction)
            for delay in (350, 1200, 3000):
                self.window.after(delay, lambda d=direction: self._resize_finviz_window(d))
            return True
        except Exception as exc:
            self.us_finviz_status.configure(text=f'Не удалось встроить Finviz {direction.upper()}: {exc}', fg='#f05260')
            return False

    def _toggle_finviz_overlay(self):
        opened=not any(self._finviz_open.values())
        self._finviz_open.update(up=opened, down=opened)
        active=[d for d in ('up','down') if self._finviz_open[d]]
        for d,host in self.finviz_hosts.items():
            if d in active:
                host.place(relx=0,rely=active.index(d)/len(active),relwidth=1,relheight=1/len(active))
                host.lift()
            else:
                host.place_forget()
        self._finviz_toggle_button.set_text('Скрыть Finviz ▴' if opened else 'Показать Finviz ▾')
        for d in self.finviz_hosts:
            self._resize_finviz_window(d)
        if active: self.open_finviz_pair()

    def _resize_finviz_window(self, direction):
        if getattr(self, '_closing', False): return
        hwnd = getattr(self, 'finviz_hwnds', {}).get(direction)
        if not hwnd:
            return
        user32 = ctypes.windll.user32
        user32.IsWindow.argtypes = [ctypes.wintypes.HWND]
        user32.IsWindow.restype = ctypes.wintypes.BOOL
        if not user32.IsWindow(hwnd):
            return
        host = self.finviz_hosts[direction]
        try:
            host.update_idletasks()
            visible=getattr(self,'_finviz_open',{}).get(direction,True)
            user32.ShowWindow.argtypes=[ctypes.wintypes.HWND,ctypes.c_int]
            user32.ShowWindow(hwnd, 8 if visible else 0)
            if not visible: return
            flags = 0x0004 | 0x0010 | 0x0020 | 0x0040
            user32 = ctypes.windll.user32
            user32.SetWindowPos.argtypes = [ctypes.wintypes.HWND, ctypes.wintypes.HWND,
                ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.wintypes.UINT]
            user32.SetWindowPos.restype = ctypes.wintypes.BOOL
            user32.SetWindowPos(hwnd, None, 0, 0, max(1, host.winfo_width()),
                max(1, host.winfo_height()), flags)
        except Exception:
            pass

    def _poll_finviz_embed(self, attempt=0):
        process = getattr(self, '_finviz_process', None)
        if process is None:
            return
        user32 = ctypes.windll.user32
        user32.IsWindow.argtypes = [ctypes.wintypes.HWND]
        user32.IsWindow.restype = ctypes.wintypes.BOOL
        for direction in ('up', 'down'):
            hwnd = self.finviz_hwnds.get(direction)
            if not hwnd or not user32.IsWindow(hwnd):
                self.finviz_hwnds.pop(direction, None)
                self._attach_finviz_window(direction)
            else:
                self._resize_finviz_window(direction)
        if len(self.finviz_hwnds) < 2 and attempt < 90:
            self.window.after(300, lambda: self._poll_finviz_embed(attempt + 1))
        elif len(self.finviz_hwnds) == 2:
            self.us_finviz_status.configure(text='Оба окна Finviz встроены. Ожидание данных страниц.', fg='#e5b64e')
        else:
            self.us_finviz_status.configure(text='Не удалось встроить окна Finviz. Проверь WebView2 и повтори запуск.', fg='#f05260')

    def _check_finviz_pages(self, process):
        if getattr(self, '_closing', False) or process is not getattr(self, '_finviz_process', None) or process.poll() is not None:
            return
        _, detail, ready = self._live_finviz_symbols()
        self.us_finviz_status.configure(text='Finviz: '+detail, fg='#00c9a7' if ready else '#e5b64e')
        self._finviz_status_after = self.window.after(2500, lambda: self._check_finviz_pages(process))

    def open_finviz_browser(self, gap_direction='all'):
        self.open_finviz_pair()

    def open_finviz_pair(self):
        if os.name != 'nt':
            self.us_finviz_status.configure(text='Встроенный режим Finviz поддерживается в Windows.', fg='#f05260')
            return
        process = getattr(self, '_finviz_process', None)
        if process is not None:
            titles = ('ACTIVITY_FINVIZ_GAP_UP', 'ACTIVITY_FINVIZ_GAP_DOWN')
            windows_exist = any(self._find_child_window(title) for title in titles)
            if process.poll() is None or windows_exist:
                self._poll_finviz_embed()
                return
            _stop_helper(process)
        if importlib.util.find_spec('webview') is None:
            messagebox.showinfo('Нужен компонент браузера', 'Для встроенных окон Finviz установи: py -3 -m pip install pywebview')
            return
        try:
            self.finviz_hwnds = {}
            self.us_finviz_status.configure(text='Запускаю два встроенных окна Finviz…', fg='#e5b64e')
            if getattr(sys, "frozen", False):
                up_url, down_url = self._finviz_urls()
                args, env = _helper_command('--finviz-helper',up_url,down_url)
                self._finviz_process = _start_helper(
                    args, cwd=str(Path(sys.executable).resolve().parent), env=env
                )
            else:
                helper = self._write_finviz_embed_helper()
                self._finviz_process = _start_helper(
                    [sys.executable, str(helper)], cwd=str(helper.parent)
                )
            self.window.after(700, lambda: self._poll_finviz_embed())
            self.window.after(1800, lambda p=self._finviz_process: self._check_finviz_pages(p))
        except Exception as exc:
            self.us_finviz_status.configure(text=f'Ошибка запуска Finviz: {exc}', fg='#f05260')
            messagebox.showerror('FINVIZ', f'Не удалось запустить встроенные окна:\n{exc}')

    def close_finviz_embeds(self):
        process = getattr(self, '_finviz_process', None)
        if process is not None and process.poll() is None:
            try:
                _stop_helper(process)
            except Exception:
                pass

    def _on_close_app(self):
        if getattr(self, '_closing', False):
            return
        self._closing = True
        _opend_shutdown.set()
        # Invalidate outstanding crypto results and cancel queued work before Tk closes.
        self.g = getattr(self, 'g', 0) + 1
        try:
            feed = getattr(self, 'feed', None)
            if feed is not None:
                feed.stop()
            for name in ('history_pool', 'analytics_pool', 'chart_pool', 'prefetch_pool'):
                pool = getattr(self, name, None)
                if pool is not None:
                    pool.shutdown(wait=False, cancel_futures=True)
            self._close_app_impl()
        finally:
            _stop_all_helpers()
            try: self.window.destroy()
            except Exception: pass

    def _close_app_impl(self):
        for cards in getattr(self,'cards',{}).values():
            for card in cards.values():card.cleanup()
        for _,card in getattr(self,'windows',[]):card.cleanup()
        if getattr(self,'overview_chart',None):self.overview_chart.cleanup()
        for slot in getattr(self,"_us_slots",[]):
            proc=slot._tv_proc
            _stop_helper(proc)
        try:
            self.window.after_cancel(self._us_clock_after_id)
        except Exception:
            pass
        try:
            pending = getattr(self, "_market_overview_after_id", None)
            if pending:
                self.window.after_cancel(pending)
        except Exception:
            pass
        self._stop_alpaca_stream()
        self.close_finviz_embeds()
        try:
            self.window.destroy()
        except Exception:
            pass

    def _paste_api_key(self, event=None):
        """Paste API key reliably on Windows, including right-click context menu."""
        widget = getattr(self, "_api_paste_target", None)
        if widget is None:
            widget = self.window.focus_get()
        try:
            value = self.window.clipboard_get()
        except Exception:
            return "break"
        if widget is None:
            return "break"
        try:
            try:
                start = widget.index("sel.first")
                end = widget.index("sel.last")
                widget.delete(start, end)
            except Exception:
                pass
            widget.insert("insert", value.strip())
            widget.icursor("end")
        except Exception:
            pass
        return "break"

    def _install_api_entry_paste(self, entry):
        entry.configure(state="normal", takefocus=True)
        entry.bind("<Control-v>", self._paste_api_key)
        entry.bind("<Control-V>", self._paste_api_key)
        entry.bind("<Shift-Insert>", self._paste_api_key)
        entry.bind("<Button-3>", lambda event, w=entry: self._show_api_paste_menu(event, w))
        entry.bind("<Button-1>", lambda event, w=entry: setattr(self, "_api_paste_target", w), add="+")
        entry.bind("<FocusIn>", lambda event, w=entry: setattr(self, "_api_paste_target", w), add="+")

    def _show_api_paste_menu(self, event, entry):
        self._api_paste_target = entry
        menu = tk.Menu(self.window, tearoff=0)
        menu.add_command(label="Вставить", command=self._paste_api_key)
        menu.add_command(label="Выделить всё", command=lambda: (entry.select_range(0, "end"), entry.icursor("end")))
        menu.tk_popup(event.x_root, event.y_root)

    def _api_keys_file(self):
        base = APP_DATA_DIR
        base.mkdir(parents=True, exist_ok=True)
        return base / "api_keys.dpapi"

    def load_saved_api_keys(self):
        """Load encrypted market-data keys into application state."""
        try:
            payload = self._read_saved_credentials()
            self.twelve_data_api_key = str(payload.get("twelve_data", ""))
            self.finnhub_api_key = ""
            return bool(self.twelve_data_api_key or self.finnhub_api_key)
        except Exception:
            return False

    def save_api_keys(self, show_message=True):
        """Persist market-data keys encrypted at rest using Windows DPAPI."""
        twelve = str(getattr(self, "twelve_data_api_key", "")).strip()
        finnhub = str(getattr(self, "finnhub_api_key", "")).strip()
        if not twelve and not finnhub:
            if show_message:
                messagebox.showwarning("API", "Сначала введи Finnhub API Key.")
            return False
        try:
            self._write_saved_credentials({"twelve_data": twelve, "finnhub": finnhub})
            if hasattr(self, "us_scan_status"):
                self.us_scan_status.configure(
                    text="API-ключи сохранены в защищённом хранилище Windows.")
            if show_message:
                messagebox.showinfo("API", "Ключи сохранены. При следующих запусках вводить их повторно не потребуется.")
            return True
        except Exception as exc:
            if show_message:
                messagebox.showerror("Сохранение API", f"Не удалось сохранить ключи: {exc}")
            elif hasattr(self, "us_scan_status"):
                self.us_scan_status.configure(text=f"Не удалось сохранить API-ключи: {exc}")
            return False

    def test_market_apis(self):
        try:
            rows = moomoo_us_snapshots(["AAPL"])
            messagebox.showinfo("Moomoo OpenD", "AAPL: " + str(rows.get("AAPL", {}).get("last_price", "Н/Д")))
        except Exception as exc:
            messagebox.showerror("Moomoo OpenD", str(exc))




































    def _alpaca_keys_path(self):
        return self._api_keys_file()

    def _read_saved_credentials(self):
        path = self._alpaca_keys_path()
        if not path.exists():
            return {}
        try:
            return json.loads(_dpapi_crypt(path.read_bytes(), decrypt=True).decode("utf-8"))
        except Exception:
            return {}

    def _write_saved_credentials(self, payload):
        path = self._alpaca_keys_path()
        existing = self._read_saved_credentials()
        existing.update(payload)
        encrypted = _dpapi_crypt(json.dumps(existing, ensure_ascii=False).encode("utf-8"), decrypt=False)
        temp = path.with_suffix(".tmp")
        temp.write_bytes(encrypted)
        temp.replace(path)

    def _remove_saved_credential(self, name):
        path = self._alpaca_keys_path()
        existing = self._read_saved_credentials()
        if name not in existing:
            return
        existing.pop(name, None)
        encrypted = _dpapi_crypt(json.dumps(existing, ensure_ascii=False).encode("utf-8"), decrypt=False)
        temp = path.with_suffix(".tmp")
        temp.write_bytes(encrypted)
        temp.replace(path)


    def _github_request(self, url, token=None, accept="application/vnd.github+json", timeout=25):
        req = urllib.request.Request(url, headers={
            "Accept": accept,
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "ActivityScanner-Updater/1.0",
        })
        # Public releases do not need a PAT. If a legacy token is ever supplied,
        # keep it out of redirected requests to GitHub's signed asset host.
        if token:
            req.add_unredirected_header("Authorization", "Bearer " + token)
        return urllib.request.urlopen(req, timeout=timeout)

    def configure_github_updates(self):
        dialog = tk.Toplevel(self.window)
        dialog.title("Activity Scanner — канал обновлений")
        dialog.configure(bg=BG)
        dialog.resizable(False, False)
        dialog.transient(self.window)
        dialog.grab_set()
        frame = tk.Frame(dialog, bg=PANEL, padx=18, pady=16)
        frame.pack(fill="both", expand=True)
        tk.Label(frame, text="ПУБЛИЧНЫЙ КАНАЛ ОБНОВЛЕНИЙ", bg=PANEL, fg=FG,
                 font=("Segoe UI", 11, "bold")).pack(anchor="w", pady=(0, 10))
        tk.Label(
            frame,
            text=("Activity Scanner проверяет опубликованные версии в GitHub.\n"
                  "Персональный токен не требуется. Установка только после подтверждения и проверки SHA256; предыдущая версия сохраняется."),
            bg=PANEL, fg="#a5b6ca", justify="left", wraplength=430,
            font=("Segoe UI", 9)
        ).pack(anchor="w", pady=(0, 10))
        repo_url = f"https://github.com/{GITHUB_OWNER}/{GITHUB_REPO}"
        link = tk.Label(frame, text=repo_url, bg=PANEL, fg="#79baff",
                        cursor="hand2", font=("Segoe UI", 9, "underline"))
        link.pack(anchor="w", pady=(0, 14))
        link.bind("<Button-1>", lambda _event: webbrowser.open(repo_url))
        row = tk.Frame(frame, bg=PANEL)
        row.pack(fill="x")
        def check_now():
            dialog.destroy()
            self.check_for_updates(silent=False)
        tk.Button(row, text="Проверить сейчас", command=check_now,
                  bg="#176b55", fg="white", relief="flat", padx=12, pady=7).pack(side="left")
        tk.Button(row, text="Закрыть", command=dialog.destroy,
                  bg="#234675", fg=FG, relief="flat", padx=12, pady=7).pack(side="right")
        dialog.update_idletasks()
        x = self.window.winfo_rootx() + max(20, (self.window.winfo_width()-dialog.winfo_width())//2)
        y = self.window.winfo_rooty() + max(20, (self.window.winfo_height()-dialog.winfo_height())//2)
        dialog.geometry(f"+{x}+{y}")

    @staticmethod
    def _version_tuple(value):
        """Normalize versions so 0.97, 0.97.0 and v0.97.0 compare equally."""
        nums = [int(x) for x in re.findall(r"\d+", str(value))[:4]]
        nums = (nums + [0, 0, 0, 0])[:4]
        return tuple(nums)

    def _update_ui(self, callback):
        if getattr(self, '_closing', False):
            return
        try:
            self.window.after(0, callback)
        except (RuntimeError, tk.TclError):
            pass

    def _update_finished(self, message=None, error=False, silent=False):
        self._update_busy = False
        if message and not silent and not getattr(self, '_closing', False):
            show = messagebox.showerror if error else messagebox.showinfo
            show('Activity Scanner — обновление', message, parent=self.window)

    def check_for_updates(self, silent=False):
        """One check/download at a time; user consent is required to install."""
        if getattr(self, '_closing', False):
            return
        if getattr(self, '_update_busy', False):
            if not silent:
                messagebox.showinfo('Обновление', 'Проверка или загрузка уже выполняется.', parent=self.window)
            return
        self._update_busy = True
        def worker():
            try:
                request = urllib.request.Request(
                    GITHUB_MANIFEST_URL,
                    headers={'User-Agent':'ActivityScanner-Updater/1.2', 'Accept':'application/json',
                             'Cache-Control':'no-cache','Pragma':'no-cache'})
                with urllib.request.urlopen(request, timeout=25) as response:
                    raw = response.read(65537)
                if len(raw)>65536:
                    raise ValueError('Слишком большой version.json.')
                manifest = json.loads(raw.decode('utf-8-sig'))
                if not isinstance(manifest, dict):
                    raise ValueError('Некорректный version.json.')
                tag = str(manifest.get('version', '')).strip()
                if not re.fullmatch(r'v?\d+\.\d+\.\d+', tag):
                    raise ValueError('Некорректный номер версии.')
                if self._version_tuple(tag) <= self._version_tuple(APP_VERSION):
                    self._update_ui(lambda: self._update_finished(
                        f'Установлена последняя версия ({APP_VERSION}).', silent=silent))
                    return
                platform_key = 'windows' if getattr(sys,'frozen',False) else 'python'
                tag, asset = _approved_update_asset(manifest, platform_key)
                notes = str(manifest.get('notes') or 'Новая версия Activity Scanner.')[:1200]
                def ask_install():
                    if getattr(self,'_closing',False):
                        self._update_busy = False
                        return
                    if messagebox.askyesno('Доступно обновление',
                        f'Доступна версия {tag}. Текущая версия: {APP_VERSION}.\n\n{notes}\n\n'
                        'Скачать проверенный файл, сохранить резервную копию и установить обновление?',
                        parent=self.window):
                        threading.Thread(target=self._download_and_install_release,
                                         args=(asset,None,tag),daemon=True).start()
                    else:
                        self._update_busy = False
                self._update_ui(ask_install)
            except Exception as exc:
                self._update_ui(lambda e=str(exc):self._update_finished(e,error=True,silent=silent))
        threading.Thread(target=worker,daemon=True).start()

    def _download_and_install_release(self, asset, token=None, tag=''):
        """Stage and verify off the UI thread; commit only after consent and clean shutdown."""
        staging = None
        try:
            frozen = bool(getattr(sys,'frozen',False))
            # Revalidate the exact release URL and digest before any download.
            platform_key = 'windows' if frozen else 'python'
            _, asset = _approved_update_asset({'version':tag, platform_key:{
                'url':asset.get('browser_download_url'), 'sha256':asset.get('digest')}},platform_key)
            if self._version_tuple(tag)<=self._version_tuple(APP_VERSION):
                raise ValueError('Установка старой или текущей версии запрещена.')
            limit = (150 if frozen else 10)*1024*1024
            with self._github_request(asset['browser_download_url'], None,
                                      accept='application/octet-stream',timeout=90) as response:
                data = response.read(limit+1)
            if len(data)>limit:
                raise ValueError('Файл обновления превышает допустимый размер.')
            digest = _verify_update_payload(data,asset,frozen)
            target = Path(sys.executable if frozen else __file__).resolve()
            import tempfile
            # Same filesystem as the target, so the final replacement can be atomic.
            staging = Path(tempfile.mkdtemp(prefix='.as-update-',dir=str(target.parent)))
            candidate = staging/'candidate.bin'
            candidate.write_bytes(data)
            if hashlib.sha256(candidate.read_bytes()).hexdigest()!=digest:
                raise ValueError('Ошибка проверки записанного файла.')
            backup = staging/(target.name+'.previous')
            if frozen:
                script = staging/'install.ps1'
                log = APP_DATA_DIR/'update_v296_10.log'
                script.write_text(_windows_update_script(target,candidate,backup,digest,log,os.getpid()),encoding='utf-8-sig')
                def handoff():
                    if getattr(self,'_closing',False):
                        shutil.rmtree(staging,ignore_errors=True)
                        self._update_busy=False
                        return
                    try:
                        # PyInstaller modifies the DLL search path. Do not pass it to PowerShell.
                        ps = Path(os.environ.get('SystemRoot',r'C:\Windows'))/'System32'/'WindowsPowerShell'/'v1.0'/'powershell.exe'
                        if not ps.is_file():
                            raise RuntimeError('Windows PowerShell не найден.')
                        k=ctypes.WinDLL('kernel32',use_last_error=True)
                        k.SetDllDirectoryW.argtypes=[ctypes.wintypes.LPCWSTR]
                        k.SetDllDirectoryW.restype=ctypes.wintypes.BOOL
                        if not k.SetDllDirectoryW(None):
                            raise ctypes.WinError(ctypes.get_last_error())
                        try:
                            subprocess.Popen([str(ps),'-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass',
                                              '-WindowStyle','Hidden','-File',str(script)],
                                             cwd=str(target.parent),env=_external_update_environment(),
                                             creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0),close_fds=True)
                        finally:
                            bundle=getattr(sys,'_MEIPASS',None)
                            if bundle:
                                k.SetDllDirectoryW(str(bundle))
                    except Exception as exc:
                        shutil.rmtree(staging,ignore_errors=True)
                        self._update_finished(f'Не удалось запустить установщик:\n{exc}',error=True)
                        return
                    # No new app launch in this process; helper waits until it and
                    # the PyInstaller parent/other same-name processes have exited.
                    self._on_close_app()
                self._update_ui(handoff)
            else:
                def install_source():
                    if getattr(self,'_closing',False):
                        shutil.rmtree(staging,ignore_errors=True)
                        self._update_busy=False
                        return
                    try:
                        shutil.copy2(target,backup)
                        os.replace(candidate,target)
                    except Exception as exc:
                        self._update_finished(f'Не удалось установить Python-обновление:\n{exc}',error=True)
                        return
                    messagebox.showinfo('Обновление',
                        'Python-файл обновлён. Программа закроется. Запусти её снова обычным способом.',
                        parent=self.window)
                    self._on_close_app()
                self._update_ui(install_source)
        except Exception as exc:
            if staging is not None:
                shutil.rmtree(staging,ignore_errors=True)
            self._update_ui(lambda e=str(exc):self._update_finished(
                f'Не удалось установить {tag}:\n{e}',error=True))

    @staticmethod
    def _format_premarket_turnover(value):
        """Show a quick liquidity marker without changing the underlying amount."""
        if value is None:
            return "Н/Д"
        try:
            amount = float(value)
        except (TypeError, ValueError):
            return "Н/Д"
        # Use text labels rather than emoji: some Windows fonts render all
        # colored emoji as the same blue placeholder glyph in ttk.Treeview.
        if amount >= 1_000_000:
            tier = "HIGH"
            value = f"${amount / 1_000_000:.2f}M"
        elif amount >= 100_000:
            tier = "MID"
            # Keep values just below $1M readable as 999.6K, not 1000K.
            value = f"${amount / 1_000:.1f}K" if amount >= 999_000 else f"${amount / 1_000:.0f}K"
        else:
            tier = "LOW"
            value = f"${amount / 1_000:.0f}K" if amount >= 1_000 else f"${amount:.0f}"
        return f"{tier} · {value}"



    def configure_twelvedata_api(self):
        dialog=tk.Toplevel(self.window)
        dialog.title('Twelve Data API')
        dialog.configure(bg=BG); dialog.resizable(False,False)
        dialog.transient(self.window); dialog.grab_set()
        frame=tk.Frame(dialog,bg=PANEL,padx=18,pady=16); frame.pack(fill='both',expand=True)
        tk.Label(frame,text='TWELVE DATA API KEY',bg=PANEL,fg=FG,
                 font=('Segoe UI',11,'bold')).pack(anchor='w',pady=(0,8))
        tk.Label(frame,text='Ключ нужен для дневного гэпа и 5-минутных свечей, VWAP и RVOL.',
                 bg=PANEL,fg='#a5b6ca',wraplength=430,justify='left').pack(anchor='w',pady=(0,10))
        value=tk.StringVar(value=str(getattr(self,'twelve_data_api_key','')))
        entry=tk.Entry(frame,textvariable=value,show='•',width=52,bg='#0b1017',fg=FG,
                       insertbackground=FG,relief='flat')
        entry.pack(fill='x',ipady=6); entry.focus_set()
        def paste():
            try: value.set(dialog.clipboard_get().strip())
            except tk.TclError: pass
        tk.Button(frame,text='Вставить API Key',command=paste,bg='#1b2837',fg=FG,relief='flat').pack(anchor='w',pady=4)
        def save():
            token=value.get().strip()
            if not token:
                messagebox.showwarning('Twelve Data','Вставь API Key.',parent=dialog); return
            self.twelve_data_api_key=token
            if self.save_api_keys(show_message=False):
                messagebox.showinfo('Twelve Data','API Key сохранён в защищённом хранилище Windows.',parent=dialog)
                dialog.destroy()
            else:
                messagebox.showerror('Twelve Data','Не удалось сохранить API Key.',parent=dialog)
        buttons=tk.Frame(frame,bg=PANEL); buttons.pack(fill='x',pady=(12,0))
        tk.Button(buttons,text='Сохранить',command=save,bg='#234675',fg=FG,relief='flat',padx=12,pady=5).pack(side='right')
        tk.Button(buttons,text='Отмена',command=dialog.destroy,bg='#1b2837',fg=FG,relief='flat',padx=12,pady=5).pack(side='right',padx=6)

    def _gap_market_clock(self):
        ny, phase, _, _ = us_session_clock()
        return ny, phase == 'MARKET OPEN'

    def _gap_session_phase(self, ny=None):
        return us_session_clock(ny)[1]

    def _draw_us_session_scale(self):
        canvas = self.us_session_scale
        canvas.delete('all')
        state = self._us_scale_state
        w = canvas.winfo_width()
        if state is None or w < 30:
            return
        ny, phase, kind = state
        early = kind == 'early'
        close, end = (13*60, 17*60) if early else (16*60, 20*60)
        sessions = (('PRE-MARKET','PREMARKET',240,570,'#e9bd57'),
                    ('MARKET OPEN','REGULAR',570,close,'#00c9a7'),
                    ('AFTER-HOURS','AFTERMARKET',close,end,'#78aaff'))
        # Proportional durations; no active segment on weekends/holidays.
        x = lambda minutes: 2 + (w-4)*(minutes-240)/(end-240)
        fmt = lambda minutes: f'{minutes//60:02d}:{minutes%60:02d}'
        minute = ny.hour*60 + ny.minute + ny.second/60
        for key,name,begin,finish,color in sessions:
            a,b = x(begin),x(finish)
            active = phase == key and kind not in ('weekend','holiday')
            canvas.create_rectangle(a+1,2,b-1,5,outline='',fill=color if active else '#35414d')
            if active:
                pos=max(a+3,min(b-3,x(minute)))
                canvas.create_oval(pos-3,0,pos+3,6,outline='',fill='#f1f5f9')
            caption = f'{name} {fmt(begin)}–{fmt(finish)}' if b-a >= 144 else name
            canvas.create_text((a+b)/2,13,text=caption,fill=color if active else '#91a5bd',
                               font=('Segoe UI',7,'bold' if active else 'normal'))

    def _update_us_session_clock(self):
        try:
            ny, phase, label, seconds = us_session_clock()
            names = {'PRE-MARKET': ('ПРЕМАРКЕТ', '#e9bd57'),
                     'MARKET OPEN': ('РЫНОК ОТКРЫТ', '#00c9a7'),
                     'AFTER-HOURS': ('ПОСТМАРКЕТ', '#78aaff'),
                     'CLOSED': ('РЫНОК ЗАКРЫТ', '#f05260')}
            title, color = names[phase]
            kind = us_day_kind(ny.date())
            if kind == 'weekend': title += ' — ВЫХОДНОЙ'
            elif kind == 'holiday': title += ' — ПРАЗДНИК'
            elif kind == 'early': title += ' · СОКРАЩЁННЫЙ ДЕНЬ (13:00 NY)'
            h, rem = divmod(seconds, 3600)
            m, sec = divmod(rem, 60)
            self.us_session_label.configure(text='●  '+title, fg=color)
            days, hours = divmod(h, 24)
            countdown = (f"{days}д " if days else "") + f"{hours:02d}:{m:02d}:{sec:02d}"
            from datetime import timezone
            target = (ny.astimezone(timezone.utc) + timedelta(seconds=seconds)).astimezone(ny.tzinfo)
            self.us_countdown_caption.configure(text=f"{label}:")
            self.us_countdown_label.configure(text=countdown)
            self.us_clock_label.configure(text=f"NY {ny:%H:%M:%S}" + (' · календарь ориентировочный' if not 2026 <= ny.year <= 2028 or target.year > 2028 else ''))
            self._us_scale_state = (ny, phase, kind)
            self._draw_us_session_scale()
            self._us_clock_after_id = self.window.after(1000, self._update_us_session_clock)
        except tk.TclError:
            pass
        except Exception:
            self.us_clock_label.configure(text='Время NY недоступно')
            self.us_countdown_label.configure(text='—')
            self._us_scale_state = None
            self._draw_us_session_scale()
            self._us_clock_after_id = self.window.after(1000, self._update_us_session_clock)









    def configure_alpaca_api(self):
        saved = self._read_saved_credentials()
        dialog = tk.Toplevel(self.window)
        dialog.title("Alpaca Market Data API")
        dialog.configure(bg=BG)
        dialog.resizable(False, False)
        dialog.transient(self.window)
        dialog.grab_set()
        frame = tk.Frame(dialog, bg=PANEL, padx=18, pady=16)
        frame.pack(fill="both", expand=True)
        tk.Label(frame, text="ПОДКЛЮЧЕНИЕ ALPACA", bg=PANEL, fg=FG,
                 font=("Segoe UI", 11, "bold")).pack(anchor="w", pady=(0, 8))
        tk.Label(frame, text="API Key ID", bg=PANEL, fg=FG).pack(anchor="w")
        key_entry = tk.Entry(frame, width=48, bg=BG, fg=FG, insertbackground=FG,
                             relief="flat", show="•")
        key_entry.pack(fill="x", pady=(3, 10))
        key_entry.insert(0, saved.get("alpaca_key", ""))
        self._install_api_entry_paste(key_entry)
        tk.Label(frame, text="Secret Key", bg=PANEL, fg=FG).pack(anchor="w")
        secret_entry = tk.Entry(frame, width=48, bg=BG, fg=FG, insertbackground=FG,
                                relief="flat", show="•")
        secret_entry.pack(fill="x", pady=(3, 8))
        secret_entry.insert(0, saved.get("alpaca_secret", ""))
        self._install_api_entry_paste(secret_entry)
        tk.Label(frame, text="Ключи хранятся локально в Windows DPAPI. Не отправляй их в чат.",
                 bg=PANEL, fg="#91a5bd", font=("Segoe UI", 8)).pack(anchor="w", pady=(0, 12))
        buttons = tk.Frame(frame, bg=PANEL)
        buttons.pack(fill="x")
        def save():
            key, secret = key_entry.get().strip(), secret_entry.get().strip()
            if not key or not secret:
                messagebox.showwarning("Alpaca API", "Нужно заполнить оба поля.", parent=dialog)
                return
            try:
                self._write_saved_credentials({"alpaca_key": key, "alpaca_secret": secret})
                self.alpaca_key, self.alpaca_secret = key, secret
                self.market_overview_status.configure(text="Ключи Alpaca сохранены · подключаем поток…", fg="#e5b64e")
                dialog.destroy()
                self.refresh_market_overview()
            except Exception as exc:
                messagebox.showerror("Alpaca API", f"Не удалось сохранить ключи: {exc}", parent=dialog)
        tk.Button(buttons, text="Сохранить и подключить", command=save,
                  bg="#236b57", fg="white", relief="flat", padx=12, pady=6).pack(side="left")
        tk.Button(buttons, text="Отмена", command=dialog.destroy,
                  bg="#234675", fg=FG, relief="flat", padx=12, pady=6).pack(side="right")

    def _load_alpaca_credentials(self):
        saved = self._read_saved_credentials()
        self.alpaca_key = str(saved.get("alpaca_key", ""))
        self.alpaca_secret = str(saved.get("alpaca_secret", ""))

    def _stop_alpaca_stream(self):
        stop = getattr(self, "_alpaca_stream_stop", None)
        if stop:
            stop.set()
        ws = getattr(self, "_alpaca_ws", None)
        if ws:
            try:
                ws.close()
            except Exception:
                pass
        self._alpaca_ws = None

    def _start_alpaca_stream(self):
        if not getattr(self, "alpaca_key", "") or not getattr(self, "alpaca_secret", ""):
            return
        if getattr(self, "_alpaca_stream_thread", None) and self._alpaca_stream_thread.is_alive():
            return
        self._alpaca_stream_stop = threading.Event()
        stop = self._alpaca_stream_stop
        def run():
            while not stop.is_set():
                authenticated = {"ok": False}
                def on_open(ws):
                    ws.send(json.dumps({"action": "auth", "key": self.alpaca_key,
                                        "secret": self.alpaca_secret}))
                def on_message(ws, message):
                    try:
                        payload = json.loads(message)
                        items = payload if isinstance(payload, list) else [payload]
                        for item in items:
                            kind = item.get("T")
                            if kind == "success" and item.get("msg") == "authenticated" and not authenticated["ok"]:
                                authenticated["ok"] = True
                                ws.send(json.dumps({"action": "subscribe", "trades": ["SPY", "QQQ", "DIA"]}))
                                self.window.after(0, lambda: self.market_overview_status.configure(
                                    text="LIVE · Alpaca IEX · подписка SPY / QQQ / DIA", fg="#00c9a7"))
                            elif kind == "t":
                                symbol = item.get("S")
                                price = float(item.get("p") or 0)
                                if symbol in ("SPY", "QQQ", "DIA") and price > 0:
                                    self.window.after(0, lambda s=symbol, p=price: self._apply_alpaca_trade(s, p))
                            elif kind == "error":
                                msg = str(item.get("msg") or item.get("message") or "ошибка потока")
                                self.window.after(0, lambda m=msg: self.market_overview_status.configure(
                                    text=f"Alpaca: {m[:100]}", fg="#f05260"))
                    except Exception:
                        pass
                def on_error(ws, error):
                    try:
                        self.window.after(0, lambda e=str(error): self.market_overview_status.configure(
                            text=f"Alpaca stream: {e[:90]}", fg="#f05260"))
                    except Exception: pass
                def on_close(ws, code, reason):
                    pass
                try:
                    app = websocket.WebSocketApp("wss://stream.data.alpaca.markets/v2/iex",
                        on_open=on_open, on_message=on_message, on_error=on_error, on_close=on_close)
                    self._alpaca_ws = app
                    app.run_forever(ping_interval=20, ping_timeout=10)
                except Exception as exc:
                    try:
                        self.window.after(0, lambda e=str(exc): self.market_overview_status.configure(
                            text=f"Alpaca stream: {e[:90]}", fg="#f05260"))
                    except Exception: pass
                if not stop.is_set():
                    stop.wait(5)
        self._alpaca_stream_thread = threading.Thread(target=run, daemon=True, name="AlpacaMarketStream")
        self._alpaca_stream_thread.start()

    def _apply_alpaca_trade(self, symbol, price):
        try:
            previous = self._market_previous_closes.get(symbol)
            if not previous:
                return
            price_label, change_label = self.market_overview_values[symbol]
            change = (price - previous) / previous * 100.0
            price_label.configure(text=f"{price:,.2f}", fg=FG)
            change_label.configure(text=f"{change:+.2f}% · LIVE IEX",
                                   fg="#00c9a7" if change >= 0 else "#f05260")
        except Exception:
            pass

    def _schedule_market_overview_refresh(self, delay_ms=15000):
        """Schedule the next automatic quote refresh without stacking timers."""
        try:
            old_id = getattr(self, "_market_overview_after_id", None)
            if old_id:
                self.window.after_cancel(old_id)
        except Exception:
            pass
        try:
            self._market_overview_after_id = self.window.after(
                delay_ms, self._auto_refresh_market_overview)
        except Exception:
            self._market_overview_after_id = None

    def _auto_refresh_market_overview(self):
        self._market_overview_after_id = None
        if getattr(self, "current_market", None) == "stocks":
            self.refresh_market_overview()
        else:
            # Keep the cadence ready; the next cycle runs only while the US tab is active.
            self._schedule_market_overview_refresh(15000)

    def _draw_market_spark(self, symbol):
        canvas = self.market_sparklines.get(symbol)
        if canvas is None: return
        canvas.delete('all')
        w,h=canvas.winfo_width(),canvas.winfo_height()
        if w<20 or h<20: return
        data=self._spark_data.get(symbol)
        if not data or len(data[1])<2:
            canvas.create_text(w/2,h/2,text='Нет графика',fill='#8993a4',font=('Segoe UI',7))
            return
        day, prices, previous=data
        lo,hi=min(prices+[previous]),max(prices+[previous]); span=max(hi-lo,0.00001)
        y=lambda p: 3+(hi-p)/span*(h-17)
        coords=[(3+i*(w-6)/(len(prices)-1),y(p)) for i,p in enumerate(prices)]
        baseline = y(previous)
        # Split at the previous-close crossing; shade each side independently.
        bg = (28, 34, 41)
        segments = []
        for (x1,y1),(x2,y2) in zip(coords,coords[1:]):
            if (y1-baseline)*(y2-baseline)<0:
                xc=x1+(x2-x1)*(baseline-y1)/(y2-y1)
                segments.extend([(x1,y1,xc,baseline),(xc,baseline,x2,y2)])
            else:
                segments.append((x1,y1,x2,y2))
        # Nested polygons approximate a gradient on a native Tk canvas.
        for x1,y1,x2,y2 in segments:
            rgb=(0,179,134) if (y1+y2)/2<=baseline else (240,82,89)
            for k in range(1,9):
                f=k/8
                alpha=0.035+0.035*k
                shade='#%02x%02x%02x'%tuple(round(v+(c-v)*alpha) for v,c in zip(bg,rgb))
                canvas.create_polygon(x1,y1,x2,y2,x2,y2+(baseline-y2)*(1-f),x1,y1+(baseline-y1)*(1-f),fill=shade,outline='')
        canvas.create_line(3,baseline,w-3,baseline,fill='#53606b',dash=(2,3))
        for x1,y1,x2,y2 in segments:
            color='#00c9a7' if (y1+y2)/2<=baseline else '#f05260'
            canvas.create_line(x1,y1,x2,y2,fill=color,width=1)
        canvas.create_text(w-3,h-2,anchor='se',text=day[5:]+' NY · 5m',fill='#91a5bd',font=('Segoe UI',7))

    def _refresh_market_sparks(self):
        import time
        if time.monotonic()-self._spark_attempt<300 and self._spark_attempt: return
        self._spark_attempt=time.monotonic()
        def worker():
            result={}; ctx=None
            try:
                _require_opend()
                from moomoo import OpenQuoteContext, RET_OK, KLType, AuType
                from zoneinfo import ZoneInfo
                now=datetime.now(ZoneInfo('America/New_York'))
                ctx=OpenQuoteContext(host='127.0.0.1',port=11111)
                for symbol in ('SPY','QQQ','DIA'):
                    try:
                        ret,frame,_=ctx.request_history_kline('US.'+symbol,start=(now.date()-timedelta(days=7)).isoformat(),end=now.date().isoformat(),ktype=KLType.K_5M,autype=AuType.NONE,max_count=1000,extended_time=False)
                        if ret!=RET_OK: continue
                        bars=[]
                        for _,row in frame.iterrows():
                            dt=datetime.strptime(str(row.get('time_key'))[:19],'%Y-%m-%d %H:%M:%S')
                            price=_moomoo_safe_float(row.get('close'))
                            if price and price>0 and dt<=now.replace(tzinfo=None): bars.append((dt,price))
                        bars.sort(); day=bars[-1][0].date(); prices=[p for d,p in bars if d.date()==day]; earlier=[p for d,p in bars if d.date()<day]
                        if len(prices)>1: result[symbol]=(day.isoformat(),prices,earlier[-1] if earlier else prices[0])
                    except Exception: continue
            except Exception: pass
            finally:
                if ctx is not None:
                    try: ctx.close()
                    except Exception: pass
            def apply():
                self._spark_data=result
                for symbol in self.market_sparklines: self._draw_market_spark(symbol)
            self.window.after(0,apply)
        threading.Thread(target=worker,daemon=True,name='MarketSparklines').start()

    def _opend_config(self):
        path = APP_DATA_DIR / 'opend_start.json'
        try:
            return path, json.loads(path.read_text(encoding='utf-8'))
        except Exception:
            return path, {}

    def _start_opend_automatically(self):
        if os.name != 'nt': return
        _, cfg = self._opend_config()
        if not cfg.get('enabled', True): return
        def worker():
            import socket
            def online():
                try:
                    with socket.create_connection(('127.0.0.1',11111),timeout=1): return True
                except OSError: return False
            if online(): return
            try:
                tasks=subprocess.check_output(['tasklist','/FO','CSV','/NH'],creationflags=0x08000000).decode(errors='replace').lower()
                if 'moomooopend.exe' in tasks or 'moomoo opend.exe' in tasks or 'futuopend.exe' in tasks: return
            except Exception: pass
            candidates=[]
            if cfg.get('path'): candidates.append(Path(cfg['path']))
            else:
                for env in ('ProgramFiles','ProgramFiles(x86)','LOCALAPPDATA','APPDATA'):
                    base=os.environ.get(env)
                    if not base: continue
                    for folder in ('Moomoo OpenD','MoomooOpenD','moomoo','Programs/Moomoo OpenD','Programs/MoomooOpenD','FutuOpenD'):
                        root=Path(base)/folder
                        if root.is_dir():
                            for name in ('MoomooOpenD.exe','Moomoo OpenD.exe','FutuOpenD.exe'):
                                candidates.extend(root.rglob(name))
                for folder in (Path.home()/'Desktop',Path.home()/'Downloads'):
                    for name in ('MoomooOpenD.exe','Moomoo OpenD.exe'):
                        candidates.append(folder/name)
                        if folder.is_dir(): candidates.extend(folder.glob('*/'+name))
            exe=next((x for x in candidates if x.is_file() and x.suffix.lower()=='.exe'),None)
            if not exe:
                self.window.after(0,lambda:messagebox.showwarning('Moomoo OpenD','OpenD не найден. Укажи путь к exe в Настройки → Американский рынок.'))
                return
            try:
                if not online(): subprocess.Popen([str(exe)],cwd=str(exe.parent))
            except OSError as exc:
                msg=str(exc)
                self.window.after(0,lambda:messagebox.showwarning('Moomoo OpenD',msg))
                return
            for _ in range(60):
                if _opend_shutdown.is_set(): return
                if online():
                    self.window.after(0,self.refresh_market_overview)
                    return
                time.sleep(2)
        threading.Thread(target=worker,daemon=True,name='OpenDAutostart').start()

    def refresh_market_overview(self):
        """Fetch SPY/QQQ/DIA snapshots from the local Moomoo OpenD service."""
        if getattr(self, "_closing", False) or not hasattr(self, "market_overview_values") or getattr(self, "_market_overview_loading", False):
            return
        try:
            pending = getattr(self, "_market_overview_after_id", None)
            if pending:
                self.window.after_cancel(pending)
        except Exception:
            pass
        self._market_overview_after_id = None
        self._market_overview_loading = True
        self.market_overview_button.configure(state="disabled", text="…")
        self.market_overview_status.configure(
            text="Подключаемся к Moomoo OpenD (127.0.0.1:11111)…", fg="#e5b64e")

        def worker():
            try:
                rows = moomoo_market_quotes()
                self.window.after(0, lambda data=rows: self._apply_market_overview(data))
            except Exception as exc:
                self.window.after(0, lambda error=str(exc): self._market_overview_failed(error))

        threading.Thread(target=worker, daemon=True, name="MoomooMarketSnapshot").start()

    def _apply_market_overview(self, rows):
        try:
            received = {row.get("symbol"): row for row in rows if row.get("symbol")}
            errors = []
            for symbol in ("SPY", "QQQ", "DIA"):
                price_label, change_label = self.market_overview_values[symbol]
                row = received.get(symbol, {})
                if row.get("error"):
                    price_label.configure(text="н/д", fg="#91a5bd")
                    change_label.configure(text=str(row["error"])[:75], fg="#e5b64e")
                    errors.append(symbol)
                    continue
                try:
                    price, previous = float(row["price"]), float(row["prev"])
                    if price <= 0 or previous <= 0:
                        raise ValueError("Некорректная цена")
                    self._market_previous_closes[symbol] = previous
                    change = float(row.get("change_pct", (price-previous)/previous*100.0))
                    price_label.configure(text=f"{price:,.2f}", fg=FG)
                    change_label.configure(text=f"{change:+.2f}%",
                                           fg="#00c9a7" if change >= 0 else "#f05260")
                except Exception:
                    errors.append(symbol)
                    price_label.configure(text="н/д", fg="#91a5bd")
                    change_label.configure(text="Некорректный ответ Moomoo", fg="#e5b64e")
            stamp = datetime.now().strftime("%H:%M:%S")
            if errors:
                self.market_overview_status.configure(
                    text=f"Moomoo OpenD · {stamp} · нет данных: {', '.join(errors)}",
                    fg="#e5b64e")
            else:
                self.market_overview_status.configure(
                    text=f"Moomoo OpenD · обновлено {stamp} · автообновление каждые 15 сек",
                    fg="#00c9a7")
        finally:
            self._market_overview_loading = False
            self.market_overview_button.configure(state="normal", text="↻")
            self._schedule_market_overview_refresh(15000)
            self._refresh_market_sparks()

    def _market_overview_failed(self, error):
        self._market_overview_loading = False
        self.market_overview_button.configure(state="normal", text="↻")
        self.market_overview_status.configure(
            text=f"Moomoo OpenD: {error[:105]}", fg="#f05260")
        self._schedule_market_overview_refresh(15000)




    def load_twelvedata_quotes(self):
        """Load daily quotes and display a simple Gap Up / Gap Down watchlist."""
        symbols = getattr(self, "us_imported_symbols", [])
        api_key = ""  # legacy local variable retained for compatibility; no external API key is used.
        if not symbols:
            messagebox.showinfo("Finviz", "Сначала загрузи тикеры из Finviz.")
            return

        self.us_load_quotes_btn.configure(state="disabled", text="Загрузка...")
        self.us_scan_status.configure(text=f"Запрашиваем Moomoo snapshots для {len(symbols)} тикеров...")
        for item in self.us_gap_tree.get_children():
            self.us_gap_tree.delete(item)

        def status(message):
            self.window.after(0, lambda m=message: self.us_scan_status.configure(text=m))

        def worker():
            try:
                snapshots = moomoo_us_snapshots(symbols)
                rows = [moomoo_daily_gap_row(symbol, snapshots.get(symbol, {})) if snapshots.get(symbol) else {"symbol":symbol,"error":"Moomoo snapshot недоступен"} for symbol in symbols]
                candidates = []
                errors = []
                for row in rows:
                    if row.get("error"):
                        errors.append(row)
                        continue
                    try:
                        gap = float(row.get("gap") or 0)
                        price = float(row.get("price") or 0)
                        if abs(gap) >= 3.0 and price >= 5.0:
                            candidates.append(row)
                    except (TypeError, ValueError):
                        errors.append({"symbol": row.get("symbol", "—"), "error": "Некорректные данные"})

                candidates.sort(key=lambda item: abs(float(item.get("gap") or 0)), reverse=True)

                def done():
                    for row in candidates:
                        side = "GAP UP" if row["gap"] > 0 else "GAP DOWN"
                        self.us_gap_tree.insert("", "end", values=(
                            row["symbol"], side, f'{row["gap"]:+.2f}%',
                            f'${row["price"]:.2f}', f'${row["prev"]:.2f}',
                            f'{row["volume"]:,}'))
                    for row in errors:
                        self.us_gap_tree.insert("", "end", values=(
                            row.get("symbol", "—"), "НЕТ ДАННЫХ", "—", "—", "—", "—"))

                    valid = sum(1 for row in rows if not row.get("error"))
                    failed = len(rows) - valid
                    self.us_feed_label.configure(
                        text="● DATA FEED: MOOMOO OPEND" if valid else "● DATA FEED: ERROR",
                        fg="#00c9a7" if valid else "#f05260")
                    market_states = {row.get("is_market_open") for row in rows if not row.get("error")}
                    if market_states == {True}:
                        market_text = "Рынок открыт"
                    elif market_states == {False}:
                        market_text = "Рынок закрыт"
                    else:
                        market_text = "Статус рынка смешанный/неизвестен"
                    refreshed_at = datetime.now().strftime("%H:%M:%S")
                    quote_times = [str(item.get("last_quote_at")) for item in rows if item.get("last_quote_at")]
                    api_time_text = max(quote_times) if quote_times else "не указан Moomoo"
                    self.us_scan_status.configure(
                        text=(f"Запрос выполнен {refreshed_at}; время котировки API: {api_time_text}. {market_text}. "
                              f"Moomoo OpenD: {len(candidates)} акций с гэпом от 3% и ценой от $5; "
                              f"успешно {valid}/{len(rows)}, ошибок {failed}."))
                    self.us_load_quotes_btn.configure(state="normal", text="Обновить котировки Moomoo")

                self.window.after(0, done)
            except Exception as exc:
                error_text = str(exc)
                def failed():
                    self.us_scan_status.configure(text=f"Ошибка Moomoo OpenD: {error_text}")
                    self.us_load_quotes_btn.configure(state="normal", text="Повторить загрузку")
                    messagebox.showerror("Moomoo OpenD", error_text)
                self.window.after(0, failed)

        threading.Thread(target=worker, daemon=True).start()

    def _live_finviz_symbols(self):
        path=APP_DATA_DIR / 'finviz_live_symbols.json'
        try:
            data=json.loads(path.read_text(encoding='utf-8'))
            if data.get('pid')!=getattr(getattr(self,'_finviz_process',None),'pid',None) or time.time()-data['time']>15: return [], 'ожидание Finviz', False
            pages=data['pages']; symbols=[]; counts=[]
            for direction in ('up','down'):
                page=pages.get(direction,{})
                if not page.get('ready'): counts.append(0); continue
                values=page.get('symbols',[]); symbols.extend(values); counts.append(len(values))
            return list(dict.fromkeys(symbols)), f'UP: {counts[0]} | DOWN: {counts[1]}' + (' · '+str(next((p.get('error') for p in pages.values() if not p.get('ready') and p.get('error')), 'ожидание'))[:90] if not all(pages.get(d,{}).get('ready') for d in ('up','down')) else ''), all(pages.get(d,{}).get('ready') for d in ('up','down'))
        except Exception: return [], 'ожидание Finviz', False

    def _switch_scan_source(self):
        self.scan_source.set('Finviz')
        self.open_finviz_pair()

    def _persist_rank_filters(self):
        try:
            rank_save_filters(rank_filter_values({k:v.get() for k,v in self._rank_filter_vars.items()}))
        except (ValueError, OSError) as exc:
            self._rank_status.configure(text=f'Фильтры: {exc}')

    def _check_rank_ticker(self):
        from tkinter import simpledialog
        symbol = simpledialog.askstring('Проверить тикер','Тикер США (например INFQ):',parent=self.window)
        if not symbol: return
        symbol = symbol.strip().upper().removeprefix('US.')
        if not re.fullmatch(r'[A-Z0-9.\-]{1,15}',symbol): return
        try: filters = rank_filter_values({k:v.get() for k,v in self._rank_filter_vars.items()})
        except ValueError as exc:
            messagebox.showerror('Фильтры',str(exc)); return
        def worker():
            ctx = None
            try:
                _require_opend()
                from moomoo import OpenQuoteContext, RET_OK
                ctx = OpenQuoteContext(host='127.0.0.1',port=11111)
                ret, frame = ctx.get_market_snapshot(['US.'+symbol])
                if ret != RET_OK or frame.empty: raise RuntimeError(str(frame))
                item = frame.iloc[0]
                row, reason = premarket_snapshot_row(item,filters)
                universe = _scan_universe_cache[1]
                membership = ('Да' if 'US.'+symbol in universe else 'Нет') if universe else 'Ещё не загружен'
                fields = ('update_time','prev_close_price','open_price','last_price','pre_price','pre_change_rate','pre_volume','pre_turnover')
                msg = '\n'.join(f'{k}: {item.get(k,"Н/Д")}' for k in fields)
                msg += f'\n\nСписок бирж: {membership}\nПроверка PRE: {reason}\nRVOL PRE не применяется; дата PRE не подтверждена.'
            except Exception as exc: msg = str(exc)
            finally:
                if ctx is not None: ctx.close()
            self.window.after(0,lambda:messagebox.showinfo('Moomoo '+symbol,msg,parent=self.window))
        threading.Thread(target=worker,daemon=True).start()

    def _build_us_scanner_workspace(self, parent):
        nav=tk.Frame(parent,bg=PANEL); nav.pack(fill='x',pady=(0,5))
        self._scanner_view=tk.StringVar(value='watch')
        for key,label in (('watch','Watchlist'),('scanner','US Scanner')):
            USControl(nav,text=label,width=125,height=30,kind='layout',variable=self._scanner_view,
                      value=key,command=lambda k=key:self._show_scanner_view(k)).pack(side='left',padx=(0,4))
        self._scanner_panel=tk.Frame(parent,bg=PANEL)
        self._watch_panel=tk.Frame(parent,bg=PANEL)
        self._build_watchlist(self._watch_panel)
        self._rank_events=queue.Queue(); self._rank_busy=False
        self._rank_scan_key=None
        self._rank_rows=[]; self._rank_generation=0
        self._rank_filter_vars={}; self._rank_trees={}; self._rank_headers={}
        controls=tk.Frame(self._scanner_panel,bg=PANEL); controls.pack(fill='x',pady=(0,4))
        filters=rank_load_filters()
        for key,label in (('gap','Gap / Pre % от'),('price','Цена $ от'),('rvol','RVOL от'),('volume','Объём от')):
            col=tk.Frame(controls,bg=PANEL); col.pack(side='left',fill='x',expand=True,padx=(0,4))
            tk.Label(col,text=label,bg=PANEL,fg=FG,font=('Segoe UI',8)).pack(anchor='w')
            var=tk.StringVar(value=f'{filters[key]:g}'); self._rank_filter_vars[key]=var
            entry=ttk.Entry(col,textvariable=var,width=7); entry.pack(fill='x')
            entry.bind('<Return>',lambda e:self._refresh_rank())
        bar=tk.Frame(self._scanner_panel,bg=PANEL); bar.pack(fill='x',pady=(0,4))
        self._rank_refresh_btn=ttk.Button(bar,text='Сканировать',command=self._refresh_rank)
        self._rank_refresh_btn.pack(side='left')
        self._rank_updated=tk.Label(bar,text='Ручное сканирование',bg=PANEL,fg='#a5b8ce',font=('Segoe UI',8))
        self._rank_updated.pack(side='right')
        self._rank_status=tk.Label(self._scanner_panel,text='Moomoo OpenD · 0 = без ограничения',bg=PANEL,fg=FG,anchor='w',justify='left',font=('Segoe UI',9))
        self._rank_status.pack(fill='x')
        self._rank_status.bind('<Configure>',lambda e:self._rank_status.configure(wraplength=max(100,e.width-4)))
        tk.Label(self._scanner_panel,text='ЛКМ: график + копирование · ПКМ: добавить в Watchlist',bg=PANEL,fg='#a5b8ce',anchor='w',font=('Segoe UI',8)).pack(fill='x',pady=(0,3))
        panes=tk.PanedWindow(self._scanner_panel,orient='vertical',bg=GRID,sashwidth=4,bd=0,showhandle=False)
        panes.pack(fill='both',expand=True)
        for direction,color in (('up',UP),('down',DOWN)):
            frame=tk.Frame(panes,bg=PANEL); panes.add(frame,minsize=100,stretch='always')
            head=tk.Label(frame,text=f'GAP {direction.upper()} (0)',bg='#1b2837',fg=color,anchor='w',font=('Segoe UI',10,'bold'),padx=8,pady=4)
            head.pack(fill='x'); self._rank_headers[direction]=head
            tree=RankTable(frame,self._rank_open_symbol,self._rank_add_watch)
            tree.pack(fill='both',expand=True); self._rank_trees[direction]=tree
        self._show_scanner_view('watch')

    def _show_scanner_view(self,key):
        self._scanner_view.set(key)
        self._scanner_panel.pack_forget(); self._watch_panel.pack_forget()
        (self._scanner_panel if key=='scanner' else self._watch_panel).pack(fill='both',expand=True)

    def _rank_open_symbol(self,symbol):
        if any(self._finviz_open.values()): self._toggle_finviz_overlay()
        slot=self._us_slots[self._us_active]
        if slot._usc_loaded and slot._usc_loaded[0]==symbol: return
        slot._usc_symbol.set(symbol); slot._load_us_chart()

    def _rank_add_watch(self,row,premarket):
        if self._watch_busy: return
        symbol,name,price,gap,volume,turnover,rvol,sector,change=row[:9]
        left=rank_gap_left(row,premarket)
        values=(symbol,name,f'${price:.2f}', '—' if premarket else f'{gap:+.2f}%',
                f'{left:.1f}%' if left is not None else '—', f'{change:+.2f}%' if change is not None else '—',rank_compact(volume))
        self._watch_import_done({symbol:values},{symbol:'up' if gap>0 else 'down'},False,None)
        self._rank_status.configure(text=f'{symbol} добавлен в Watchlist')

    def _rank_render(self,rows,phase,filters):
        clean=list({r[0]:r for r in rows if rank_matches(r,phase,filters)}.values())
        self._rank_rows=clean
        for direction,tree in self._rank_trees.items():
            selected=[r for r in clean if (r[3]>0)==(direction=='up')]
            tree.premarket=phase=='PRE-MARKET'; tree.set_rows(selected)
            title='PRE' if tree.premarket else 'GAP'
            self._rank_headers[direction].configure(text=f'{title} {direction.upper()} ({len(selected)})')

    def _rank_tick(self):
        try:
            while True:
                try: kind,generation,payload=self._rank_events.get_nowait()
                except queue.Empty: break
                if generation!=self._rank_generation: continue
                if kind=='status': self._rank_status.configure(text=payload)
                elif kind=='partial':
                    phase,day,filters,rows=payload
                    if moomoo_scan_session()==(phase,day): self._rank_render(rows,phase,filters)
                elif kind=='done':
                    phase,day,filters,rows,label,complete,error=payload
                    self._rank_busy=False; self._rank_refresh_btn.configure(state='normal')
                    if moomoo_scan_session()!=(phase,day):
                        self._rank_status.configure(text='Торговая сессия изменилась · нажмите Сканировать повторно')
                        continue
                    if error:
                        self._rank_status.configure(text='Ошибка OpenD: '+error[:180]+' · данные могут быть устаревшими')
                        continue
                    self._rank_render(rows,phase,filters)
                    stamp=datetime.now(__import__('zoneinfo').ZoneInfo('America/New_York')).strftime('%H:%M:%S')
                    self._rank_updated.configure(text=('Обновлено: ' if complete else 'Частично: ')+stamp+' NY')
                    self._rank_status.configure(text=label+(' · неполный ответ' if not complete else ''))
        finally:
            self.window.after(250,self._rank_tick)

    def _refresh_rank(self):
        if self._rank_busy: return
        try:
            filters=rank_filter_values({k:v.get() for k,v in self._rank_filter_vars.items()})
            rank_save_filters(filters)
        except (ValueError,OSError) as exc:
            self._rank_status.configure(text=f'Фильтры: {exc}'); return
        phase,day=moomoo_scan_session(); key=(phase,day,tuple(sorted(filters.items())))
        changed=self._rank_scan_key!=key
        if changed:
            self._rank_render([],phase,filters)
        self._rank_scan_key=key; self._rank_busy=True; self._rank_generation+=1
        generation=self._rank_generation
        self._rank_refresh_btn.configure(state='disabled')
        self._rank_status.configure(text=f'Moomoo · {phase} · полный проход')
        events=self._rank_events
        def progress(message): events.put(('status',generation,message))
        def partial(rows):
            if changed: events.put(('partial',generation,(phase,day,filters,rows)))
        def worker():
            try: rows,label,complete=moomoo_rank_scan(phase,day,progress,filters,None,partial); error=None
            except Exception as exc: rows=[]; label=''; complete=False; error=str(exc)
            events.put(('done',generation,(phase,day,filters,rows,label,complete,error)))
        threading.Thread(target=worker,daemon=True,name='USGapScanner').start()

    def refresh_imported_quotes(self):
        symbols=getattr(self,"us_imported_symbols",[])
        if not symbols:
            messagebox.showinfo("Котировки","Сначала загрузи тикеры из Finviz.")
            return
        key=self.us_key_entry.get().strip()
        secret=self.us_secret_entry.get().strip()
        if not key or not secret:
            messagebox.showwarning("Alpaca API","Введи API Key и Secret Key Alpaca. Не отправляй ключи в чат.")
            return
        self.us_quotes_btn.configure(state="disabled",text="Загрузка...")
        self.us_scan_status.configure(text="Запрашиваем snapshot котировки IEX...")
        def status(msg):
            self.window.after(0,lambda m=msg:self.us_scan_status.configure(text=m))
        def worker():
            try:
                rows=alpaca_snapshot_symbols(symbols,key,secret,status)
                def done():
                    for item in self.us_gap_tree.get_children():
                        self.us_gap_tree.delete(item)
                    for row in rows:
                        if row.get("error"):
                            self.us_gap_tree.insert("", "end", values=(
                                row["symbol"],"НЕТ ДАННЫХ","—","—","—","—","—"))
                            continue
                        side="GAP UP" if row["gap"]>0 else "GAP DOWN"
                        self.us_gap_tree.insert("", "end", values=(
                            row["symbol"],side,f'{row["gap"]:+.2f}%',
                            f'${row["price"]:.2f}',f'${row["prev"]:.2f}',
                            f'{row["volume"]:,}',"—"))
                    valid=sum(1 for r in rows if not r.get("error"))
                    self.us_scan_status.configure(
                        text=f"Котировки IEX получены: {valid}/{len(rows)}. RVOL пока не рассчитан; IEX покрывает только одну биржу.")
                    self.us_quotes_btn.configure(state="normal",text="Обновить котировки IEX")
                self.window.after(0,done)
            except Exception as exc:
                err=str(exc)
                def failed():
                    self.us_scan_status.configure(text=f"Ошибка загрузки котировок: {err}")
                    self.us_quotes_btn.configure(state="normal",text="Повторить загрузку")
                    messagebox.showerror("Alpaca Market Data",err)
                self.window.after(0,failed)
        threading.Thread(target=worker,daemon=True).start()

    def start_us_gap_scan(self):
        key=self.us_key_entry.get().strip()
        secret=self.us_secret_entry.get().strip()
        if not key or not secret:
            messagebox.showwarning("Alpaca API","Введи API Key и Secret Key Alpaca. Ключи не отправляй в чат.")
            return
        self.us_scan_btn.configure(state="disabled",text="Сканирование...")
        self.us_scan_status.configure(text="Получаем список активных акций США...")
        for item in self.us_gap_tree.get_children():
            self.us_gap_tree.delete(item)
        def status(msg):
            self.window.after(0,lambda m=msg:self.us_scan_status.configure(text=m))
        def worker():
            try:
                rows,total=alpaca_gap_scan(key,secret,status)
                def done():
                    for row in rows:
                        side="GAP UP" if row["gap"]>0 else "GAP DOWN"
                        self.us_gap_tree.insert("", "end", values=(
                            row["symbol"],side,f'{row["gap"]:+.2f}%',
                            f'${row["price"]:.2f}',f'${row["prev"]:.2f}',
                            f'{row["volume"]:,}',"Не рассчитан"))
                    self.us_scan_status.configure(
                        text=f"Готово: {len(rows)} кандидатов из {total} активных акций. RVOL и Premarket ещё не проверены; источник IEX.")
                    self.us_scan_btn.configure(state="normal",text="Сканировать рынок")
                self.window.after(0,done)
            except Exception as exc:
                error_text=str(exc)
                def failed(err=error_text):
                    self.us_scan_status.configure(text=f"Ошибка: {err}")
                    self.us_scan_btn.configure(state="normal",text="Повторить сканирование")
                    messagebox.showerror("Ошибка сканирования",err)
                self.window.after(0,failed)
        threading.Thread(target=worker,daemon=True).start()

    def _manual_levels(self):
        if not hasattr(self, '_us_manual_levels'):
            self._us_levels_path = APP_DATA_DIR / 'us_manual_levels.json'
            _migrate_legacy_file(Path(__file__).resolve().parent/'activity_scanner_data'/'us_manual_levels.json',self._us_levels_path)
            try:
                self._us_manual_levels = json.loads(self._us_levels_path.read_text(encoding='utf-8'))
                if not isinstance(self._us_manual_levels, dict): self._us_manual_levels = {}
            except Exception: self._us_manual_levels = {}
        return self._us_manual_levels

    def _manual_level_effect(self, symbol, price, direction, target=None):
        levels = self._manual_levels().get(symbol, [])
        candidates = [float(x) for x in levels if (float(x)-price)*direction > 0 and (target is None or (float(x)-target)*direction < 0)]
        if not candidates: return 0, 'Ручных препятствий нет' if levels else 'Ручные уровни не заданы'
        level = min(candidates, key=lambda x: abs(x-price))
        distance = abs(level-price)/price*100
        penalty = 15 if distance < .5 else 10 if distance < 1 else 5 if distance < 2 else 0
        return penalty, f'Ручной уровень ${level:.2f} · {distance:.2f}% · −{penalty} баллов'

    def _build_watchlist(self, parent):
        head=tk.Frame(parent,bg=PANEL); head.pack(fill='x',pady=(0,8))
        tk.Label(head,text='WATCHLIST',bg=PANEL,fg=FG,font=('Segoe UI',11,'bold')).pack(side='left')
        for text,kind,width,action,hint in (
                ('','clear',34,self._watch_clear,'Очистить Watchlist'),
                ('','refresh',34,lambda:self._watch_import(True),'Обновить Watchlist из Finviz'),
                ('Добавить','button',84,lambda:self._watch_import(False),'Добавить акции из Finviz')):
            btn=USControl(head,text=text,kind=kind,width=width,height=28,command=action)
            btn.pack(side='right',padx=(4,0)); self.tooltip(btn,hint)
        self._watch_manual_symbol=tk.StringVar()
        manual_field,manual=_us_symbol_field(head,self._watch_manual_symbol,width=88,height=28)
        manual_field.pack(side='right',padx=(4,0))
        self.tooltip(manual,'Ввести тикер вручную · Enter для добавления')
        def focus_manual(event=None):
            manual.focus_force()
            if sys.platform == 'win32':
                try:
                    import ctypes
                    from ctypes import wintypes
                    u=ctypes.windll.user32
                    u.SetFocus.argtypes=[wintypes.HWND]; u.SetFocus.restype=wintypes.HWND
                    u.SetFocus(manual.winfo_id())
                except Exception: pass
        def submit_manual(event=None):
            self._watch_add_manual()
            return 'break'
        manual.bind('<Button-1>',focus_manual,add='+')
        manual.bind('<Return>',submit_manual)
        self.watch_status=tk.Label(parent,text='0 акций · ручное обновление',bg=PANEL,fg=FG,anchor='w'); self.watch_status.pack(fill='x')

        # Vertical split: Watchlist above, selected-symbol news below.
        self.watch_news_split=tk.PanedWindow(parent,orient='vertical',bg=GRID,
                                             sashwidth=3,showhandle=False,
                                             sashrelief='flat',bd=0)
        self.watch_news_split.pack(fill='both',expand=True,pady=(3,0))
        watch_area=tk.Frame(self.watch_news_split,bg=PANEL)
        news_area=tk.Frame(self.watch_news_split,bg=PANEL)
        self.watch_news_split.add(watch_area,minsize=170,stretch='always')
        self.watch_news_split.add(news_area,minsize=130,stretch='always')

        frame=tk.Frame(watch_area,bg=PANEL); frame.pack(fill='both',expand=True)
        cols=('Ticker','Company','Price','Gap %','Gap Left %','Change %','Volume')
        self.watch_tree=ttk.Treeview(frame,columns=cols,show='tree headings',selectmode='browse',style='Watch.Treeview')
        self.watch_tree.column('#0',width=28,minwidth=28,stretch=False,anchor='center')
        self.watch_tree.heading('#0',text='●',command=lambda:self._watch_sort('#0'))
        self._watch_marks={}
        self._watch_mark_images={}
        self._watch_mark_colors={'yellow':'#eab308','green':'#22c55e'}
        for name,color in self._watch_mark_colors.items():
            img=tk.PhotoImage(master=self.watch_tree,width=12,height=12)
            for y in range(12):
                for x in range(12):
                    if (x-5.5)**2+(y-5.5)**2<=25: img.put(color,(x,y))
            self._watch_mark_images[name]=img
        self._watch_mark_images['']=tk.PhotoImage(master=self.watch_tree,width=12,height=12)
        self.watch_tree.bind('<Button-3>',self._watch_mark_menu)
        for col in cols:
            self.watch_tree.heading(col,text=col,command=lambda c=col:self._watch_sort(c))
            self.watch_tree.column(col,width=230 if col=='Company' else 85,minwidth=100 if col=='Company' else 45,anchor='w' if col=='Company' else 'center')
        scroll=ttk.Scrollbar(frame,orient='vertical',command=self.watch_tree.yview); scroll.pack(side='right',fill='y')
        self.watch_tree.configure(yscrollcommand=scroll.set); self.watch_tree.pack(fill='both',expand=True)
        self.watch_tree.tag_configure('up',foreground=FG); self.watch_tree.tag_configure('down',foreground=FG)
        self.watch_tree.tag_configure('watch_even',background=PANEL)
        self.watch_tree.tag_configure('watch_odd',background='#16212c')
        self.watch_tree.bind('<ButtonRelease-1>',self._watch_symbol_clicked)
        self.watch_tree.bind('<Button-2>',self._watch_remove)
        self.watch_tree.bind('<Control-c>',lambda e:self._watch_copy_selected())
        self.watch_tree.bind('<Control-C>',lambda e:self._watch_copy_selected())
        self._watch_order={}
        self._watch_busy=False
        self._watch_restore()
        self._watch_cell_labels = {}
        self._watch_cell_signature = None
        self.watch_tree.after(100, self._watch_paint_cells)

        news_head=tk.Frame(news_area,bg=PANEL); news_head.pack(fill='x',pady=(4,3))
        self.watch_news_title=tk.Label(news_head,text='NEWS · выбери тикер в Watchlist',
                                       bg=PANEL,fg=FG,font=('Segoe UI',10,'bold'),anchor='w')
        self.watch_news_title.pack(side='left',fill='x',expand=True)
        self.watch_news_status=tk.Label(news_head,text='Finnhub',bg=PANEL,fg='#8d9aaa',
                                        font=('Segoe UI',8))
        self.watch_news_status.pack(side='right')
        controls=tk.Frame(news_area,bg=PANEL); controls.pack(fill='x',pady=(0,4))
        self._news_period=tk.StringVar(value='24 часа')
        period=_us_dropdown(controls,self._news_period,('Сегодня','24 часа','3 дня','7 дней'),self._render_news,width=112,height=28)
        period.pack(side='left'); self.tooltip(period,'Период новостей')
        self._news_ru=tk.BooleanVar(value=True)
        lang=USControl(controls,text='Русский',width=90,height=28,kind='toggle',variable=self._news_ru,command=self._render_news)
        lang.pack(side='left',padx=5); self.tooltip(lang,'Перевод новостей на русский')
        refresh=USControl(controls,text='Новости',width=102,height=28,kind='refresh_text',command=lambda:self._load_company_news(self._news_ticker) if self._news_ticker else None)
        refresh.pack(side='right'); self.tooltip(refresh,'Обновить новости выбранной акции')
        self._news_ticker=''; self._news_generation=0; self._news_raw=[]; self._news_translations={}; self._news_pending=set()
        news_frame=tk.Frame(news_area,bg=PANEL); news_frame.pack(fill='both',expand=True)
        news_cols=('Time','Source','Headline','Catalyst')
        self.watch_news_tree=ttk.Treeview(news_frame,columns=news_cols,show='headings',selectmode='browse')
        self.watch_news_tree.heading('Time',text='Время ET')
        self.watch_news_tree.heading('Source',text='Источник')
        self.watch_news_tree.heading('Headline',text='Заголовок')
        self.watch_news_tree.heading('Catalyst',text='Катализатор')
        self.watch_news_tree.column('Time',width=105,minwidth=85,anchor='center',stretch=False)
        self.watch_news_tree.column('Source',width=115,minwidth=80,anchor='w',stretch=False)
        self.watch_news_tree.column('Headline',width=340,minwidth=150,anchor='w',stretch=True)
        self.watch_news_tree.column('Catalyst',width=145,minwidth=115,anchor='center',stretch=False)
        news_scroll=ttk.Scrollbar(news_frame,orient='vertical',command=self.watch_news_tree.yview)
        news_scroll.pack(side='right',fill='y')
        self.watch_news_tree.configure(yscrollcommand=news_scroll.set)
        self.watch_news_tree.pack(fill='both',expand=True)
        self.watch_news_tree.bind('<Double-Button-1>',self._open_selected_company_news)
        self._watch_news_items={}
        self.watch_news_tree.tag_configure('fresh',foreground=FG)
        # Highlight every article published on the current New York calendar date.
        self.watch_news_tree.tag_configure('today',background=PANEL,foreground=FG)
        self.watch_news_tree.tag_configure('recent',foreground=FG)
        self.watch_news_tree.tag_configure('catalyst_strong',foreground='#f2a0a8')
        self.watch_news_tree.tag_configure('catalyst_medium',foreground='#e5b64e')
        self.watch_news_tree.tag_configure('catalyst_weak',foreground='#aab3bf')

    def _watch_copy_selected(self):
        selection = self.watch_tree.selection()
        if not selection:
            self.watch_status.configure(text='Выбери акцию для копирования тикера')
            return
        ticker = self.watch_tree.set(selection[0], 'Ticker').strip().upper()
        if not ticker:
            return
        try:
            self.window.clipboard_clear()
            self.window.clipboard_append(ticker)
            self.window.update_idletasks()
            self.watch_status.configure(text=f'Тикер {ticker} скопирован')
        except Exception as exc:
            self.watch_status.configure(text=f'Не удалось скопировать тикер: {exc}')

    def _watch_clear(self):
        if self._watch_busy:
            self.watch_status.configure(text='Дождись завершения обновления Watchlist')
            return
        rows = self.watch_tree.get_children()
        if not rows:
            self.watch_status.configure(text='Watchlist уже пуст')
            return
        if not messagebox.askyesno('Очистить Watchlist',
                                   f'Удалить все {len(rows)} акций из Watchlist?'):
            return
        for iid in rows:
            self.watch_tree.delete(iid)
        self._watch_marks.clear()
        self._watch_save()
        self._news_ticker = ''
        self._news_raw = []
        self._news_translations = {}
        self._news_pending = set()
        for iid in self.watch_news_tree.get_children():
            self.watch_news_tree.delete(iid)
        self.watch_news_title.configure(text='NEWS · выбери тикер в Watchlist')
        self.watch_news_status.configure(text='Finnhub')
        self.watch_status.configure(text='Watchlist очищен · 0 акций')

    def _watch_paint_cells(self):
        """Keep native Treeview sorting, marks and selection; paint individual visible cells."""
        tree = self.watch_tree
        try:
            if not tree.winfo_exists(): return
            if tree.winfo_ismapped():
                rows = tree.get_children()
                selected = set(tree.selection())
                height, width = tree.winfo_height(), tree.winfo_width()
                visible = []
                for index, iid in enumerate(rows):
                    rect = tree.bbox(iid, 'Ticker')
                    if not rect or rect[1] >= height or rect[1]+rect[3] > height: continue
                    bg = '#233b57' if iid in selected else (PANEL if index % 2 == 0 else '#16212c')
                    for col in ('Ticker', 'Gap %', 'Change %'):
                        box = tree.bbox(iid, col)
                        if not box or box[0]<0 or box[0]+box[2]>width: continue
                        value = tree.set(iid,col)
                        fg = FG
                        if col != 'Ticker':
                            try:
                                n = float(value.replace('%','').replace(',','').replace('−','-').strip())
                                fg = '#00c9a7' if n>0 else '#f05260' if n<0 else FG
                            except (ValueError, AttributeError): pass
                        visible.append((iid,col,box,value,bg,fg))
                signature = (tuple(rows),tuple(visible),tuple(sorted(selected)))
                if signature != self._watch_cell_signature:
                    self._watch_cell_signature = signature
                    for index,iid in enumerate(rows):
                        tags = tuple(t for t in tree.item(iid,'tags') if t not in ('watch_even','watch_odd'))
                        wanted = tags + ('watch_even' if index%2==0 else 'watch_odd',)
                        if tuple(tree.item(iid,'tags')) != wanted: tree.item(iid,tags=wanted)
                    active = set()
                    for slot, (_,col,box,value,bg,fg) in enumerate(visible):
                        active.add(slot)
                        label = self._watch_cell_labels.get(slot)
                        if label is None:
                            label = tk.Label(tree,bd=0,highlightthickness=0,padx=0,pady=0)
                            self._watch_cell_labels[slot] = label
                            for seq in ('<ButtonPress-1>','<ButtonRelease-1>','<Button-2>','<Button-3>','<MouseWheel>','<Button-4>','<Button-5>'):
                                def forward(event, sequence=seq):
                                    args = dict(x=event.x_root-tree.winfo_rootx(), y=event.y_root-tree.winfo_rooty(), state=event.state)
                                    if sequence == '<MouseWheel>': args['delta']=event.delta
                                    tree.event_generate(sequence, **args)
                                    return 'break'
                                label.bind(seq,forward)
                        label.configure(text=value,bg=bg,fg=fg,font=('Segoe UI',10,'bold' if col=='Ticker' else 'normal'))
                        x,y,w,h=box
                        label.place(x=x,y=y,width=w,height=h)
                    for slot,label in self._watch_cell_labels.items():
                        if slot not in active: label.place_forget()
            elif self._watch_cell_signature is not None:
                self._watch_cell_signature=None
                for label in self._watch_cell_labels.values(): label.place_forget()
        except tk.TclError:
            pass
        finally:
            if tree.winfo_exists(): tree.after(100,self._watch_paint_cells)

    def _watch_symbol_clicked(self, event):
        if self.watch_tree.identify_region(event.x,event.y) not in ('cell','tree'):
            return
        iid=self.watch_tree.identify_row(event.y)
        if not iid:
            return
        self.watch_tree.selection_set(iid)
        ticker=self.watch_tree.set(iid,'Ticker').strip().upper()
        self._load_company_news(ticker)
        # Keep the existing one-click chart-opening behavior.
        self._open_us_chart_row(event,self.watch_tree)

    def _fullscreen_hotkey_poll(self):
        try:
            if os.name!='nt':return
            u=ctypes.windll.user32; H=ctypes.wintypes.HWND
            u.GetForegroundWindow.restype=H; u.GetAncestor.argtypes=[H,ctypes.c_uint];u.GetAncestor.restype=H
            code=self._fullscreen_key(); keys={'Space':32,'Enter':13,'Backspace':8,'PageUp':33,'PageDown':34,'ArrowLeft':37,'ArrowUp':38,'ArrowRight':39,'ArrowDown':40,'Escape':27,'Delete':46,'Tab':9,'Home':36,'End':35,'Insert':45,'Minus':189,'Equal':187,'Comma':188,'Period':190,'Slash':191,'Backslash':220,'Semicolon':186,'Quote':222,'BracketLeft':219,'BracketRight':221,'Backquote':192}
            vk=keys.get(code,0)
            if code.startswith(('Key','Digit')):vk=ord(code[-1])
            elif code.startswith('F') and code[1:].isdigit():vk=111+int(code[1:])
            down=bool(vk and u.GetAsyncKeyState(vk)&0x8000); was=getattr(self,'_fullscreen_down',False);self._fullscreen_down=down
            if not down or was or any(u.GetAsyncKeyState(k)&0x8000 for k in (16,17,18)):return
            state=getattr(self,'_fullscreen_chart',None)
            top=state[2] if state else self.window
            if u.GetForegroundWindow()!=u.GetAncestor(top.winfo_id(),2):return
            focus=self.window.focus_get()
            if focus and focus.winfo_class() in ('Entry','TEntry','Text','TCombobox','Spinbox','TSpinbox'):return
            dialog=getattr(self,'_workspace_settings',None)
            if dialog and dialog.winfo_exists():return
            if state:self._fullscreen_exit();return
            x,y=self.window.winfo_pointerxy()
            candidates=[]
            if self.current_market=='stocks':candidates=[(slot._usc_canvas,slot._tv_hwnd) for slot in getattr(self,'_us_slots',[])]
            elif self.current_market=='crypto':
                candidates=[(c.host,c.hwnd) for c in self.cards.get(self.tabs.index('current'),{}).values()]
                c=getattr(self,'overview_chart',None)
                if c and c.winfo_exists():candidates.append((c.host,c.hwnd))
            for host,hwnd in candidates:
                if hwnd and host.winfo_ismapped() and host.winfo_rootx()<=x<host.winfo_rootx()+host.winfo_width() and host.winfo_rooty()<=y<host.winfo_rooty()+host.winfo_height():
                    self._fullscreen_toggle(host,hwnd);break
        except Exception:pass
        finally:self.window.after(40,self._fullscreen_hotkey_poll)

    def _fullscreen_key_path(self):
        return APP_DATA_DIR/'fullscreen_key.json'

    def _fullscreen_key(self):
        try: return str(json.loads(self._fullscreen_key_path().read_text(encoding='utf-8')))
        except (OSError,ValueError): return 'KeyV'

    def _fullscreen_toggle(self,host,hwnd):
        if os.name!='nt' or not hwnd:return
        if getattr(self,'_fullscreen_chart',None):
            self._fullscreen_exit(); return
        if not host.winfo_exists():return
        top=tk.Toplevel(self.window,bg=BG); top.withdraw(); top.overrideredirect(True)
        top.geometry(f'{self.window.winfo_screenwidth()}x{self.window.winfo_screenheight()}+0+0')
        top.attributes('-topmost',True)
        panel=tk.Frame(top,bg=BG); panel.pack(fill='both',expand=True)
        top.deiconify(); top.update_idletasks()
        u=ctypes.windll.user32; H=ctypes.wintypes.HWND
        u.SetParent.argtypes=[H,H]; u.SetParent.restype=H
        u.SetParent(hwnd,panel.winfo_id())
        self._fullscreen_chart=(host,hwnd,top,panel)
        top.bind('<Escape>',lambda e:self._fullscreen_exit())
        top.protocol('WM_DELETE_WINDOW',self._fullscreen_exit)
        self._fullscreen_resize(host,hwnd)

    def _fullscreen_resize(self,host,hwnd):
        state=getattr(self,'_fullscreen_chart',None)
        if not state or state[1]!=hwnd:return False
        if not host.winfo_exists():self._fullscreen_exit();return False
        panel=state[3]; u=ctypes.windll.user32; H=ctypes.wintypes.HWND
        u.SetWindowPos.argtypes=[H,H,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.wintypes.UINT]
        u.ShowWindow.argtypes=[H,ctypes.c_int]; u.ShowWindow(hwnd,8)
        u.SetWindowPos(hwnd,None,0,0,max(1,panel.winfo_width()),max(1,panel.winfo_height()),0x34)
        return True

    def _fullscreen_exit(self):
        state=getattr(self,'_fullscreen_chart',None)
        if not state:return
        self._fullscreen_chart=None
        host,hwnd,top,panel=state
        if host.winfo_exists():
            u=ctypes.windll.user32; H=ctypes.wintypes.HWND
            u.SetParent.argtypes=[H,H]; u.SetParent.restype=H
            u.SetParent(hwnd,host.winfo_id())
        top.destroy()

    def _fullscreen_request(self,folder,host,hwnd):
        request=folder/'fullscreen'
        if request.exists():
            request.unlink(missing_ok=True)
            self._fullscreen_toggle(host,hwnd)

    def open_workspace_settings(self):
        existing=getattr(self,'_workspace_settings',None)
        if existing is not None and existing.winfo_exists():
            existing.lift(); existing.focus_force(); return
        dialog=tk.Toplevel(self.window)
        self._workspace_settings=dialog
        dialog.title('Настройки Activity Scanner')
        dialog.geometry('750x620')
        dialog.minsize(650,560)
        dialog.configure(bg=PANEL)
        dialog.transient(self.window)
        dialog.grab_set()
        heading=tk.Frame(dialog,bg=BG); heading.pack(fill='x')
        tk.Frame(heading,bg='#3478f6',width=3).pack(side='left',fill='y')
        title_area=tk.Frame(heading,bg=BG); title_area.pack(side='left',fill='x',expand=True,padx=16,pady=12)
        tk.Label(title_area,text='НАСТРОЙКИ',bg=BG,fg=FG,font=('Segoe UI',15,'bold')).pack(anchor='w')
        tk.Label(title_area,text='Торговое пространство · подключения · горячие клавиши',bg=BG,fg='#91a5bd',font=('Segoe UI',9)).pack(anchor='w',pady=(3,0))
        tk.Label(heading,text='v'+APP_VERSION,bg=BG,fg='#91a5bd',font=('Segoe UI',9)).pack(side='right',padx=16)
        tk.Frame(dialog,bg=GRID,height=1).pack(fill='x')
        tabs=ttk.Notebook(dialog); tabs.pack(fill='both',expand=True,padx=16,pady=(12,8))
        us=tk.Frame(tabs,bg=PANEL,padx=16,pady=12)
        crypto=tk.Frame(tabs,bg=PANEL,padx=16,pady=12)
        general=tk.Frame(tabs,bg=PANEL); tabs.add(general,text='Общее')
        tabs.add(us,text='Американский рынок'); tabs.add(crypto,text='Crypto')
        subtabs=ttk.Notebook(general); subtabs.pack(fill='both',expand=True,padx=12,pady=12)
        hot=tk.Frame(subtabs,bg=PANEL,padx=12,pady=12); subtabs.add(hot,text='Горячие клавиши')
        tk.Label(hot,text='Полноэкранный режим графика',bg=PANEL,fg=FG,font=('Segoe UI',11,'bold')).pack(anchor='w')
        keyvar=tk.StringVar(value=self._fullscreen_key().removeprefix('Key').removeprefix('Digit'))
        def capture():
            keyvar.set('Нажми клавишу…'); button.focus_set()
            def assign(e):
                k=e.keysym
                if k in ('Shift_L','Shift_R','Control_L','Control_R','Alt_L','Alt_R','Meta_L','Meta_R'):return 'break'
                mapping={'space':'Space','Return':'Enter','BackSpace':'Backspace','Prior':'PageUp','Next':'PageDown','Left':'ArrowLeft','Right':'ArrowRight','Up':'ArrowUp','Down':'ArrowDown','Escape':'Escape','Delete':'Delete','Tab':'Tab','minus':'Minus','equal':'Equal','comma':'Comma','period':'Period','slash':'Slash','backslash':'Backslash','semicolon':'Semicolon','apostrophe':'Quote','bracketleft':'BracketLeft','bracketright':'BracketRight','grave':'Backquote'}
                code=mapping.get(k,k)
                if len(k)==1 and k.isascii() and k.isalpha():code='Key'+k.upper()
                elif len(k)==1 and k.isdigit():code='Digit'+k
                elif not (k in mapping or k in ('Home','End','Insert') or (k.startswith('F') and k[1:].isdigit())):return 'break'
                path=self._fullscreen_key_path(); path.parent.mkdir(parents=True,exist_ok=True); path.write_text(json.dumps(code),encoding='utf-8')
                keyvar.set(code.removeprefix('Key').removeprefix('Digit')); button.unbind('<KeyPress>');return 'break'
            button.bind('<KeyPress>',assign)
        button=ttk.Button(hot,textvariable=keyvar,command=capture); button.pack(anchor='w',pady=8)
        tk.Label(hot,text='Нажми кнопку и выбери клавишу. Повторное нажатие возвращает график.',bg=PANEL,fg=FG,wraplength=500,justify='left').pack(anchor='w')
        def label(parent,text,**kw):
            return tk.Label(parent,text=text,bg=PANEL,fg=FG,anchor='w',justify='left',**kw)
        label(us,'Moomoo OpenD',font=('Segoe UI',11,'bold')).pack(fill='x')
        label(us,'Котировки, графики, индексы и Watchlist · 127.0.0.1:11111').pack(fill='x',pady=4)
        status=label(us,'Авторизация через приложение Moomoo OpenD'); status.pack(fill='x')
        def test():
            status.configure(text='Проверка подключения…'); check.configure(state='disabled')
            def worker():
                try:
                    rows=moomoo_us_snapshots(['AAPL']); price=rows.get('AAPL',{}).get('last_price')
                    msg='Подключение работает · AAPL: '+str(price) if price is not None else 'Нет котировки AAPL'
                except Exception as exc: msg='Ошибка: '+str(exc)[:150]
                def done():
                    if dialog.winfo_exists(): status.configure(text=msg); check.configure(state='normal')
                self.window.after(0,done)
            threading.Thread(target=worker,daemon=True).start()
        check=ttk.Button(us,text='Проверить Moomoo',command=test); check.pack(anchor='w',pady=5)
        config_path, config = self._opend_config()
        auto=tk.BooleanVar(value=config.get('enabled',True))
        executable=tk.StringVar(value=config.get('path',''))
        def save_opend():
            config_path.parent.mkdir(parents=True,exist_ok=True)
            config_path.write_text(json.dumps({'enabled':auto.get(),'path':executable.get().strip()},ensure_ascii=False),encoding='utf-8')
        ttk.Checkbutton(us,text='Запускать OpenD вместе с Activity Scanner',variable=auto,command=save_opend).pack(anchor='w')
        path_row=tk.Frame(us,bg=PANEL); path_row.pack(fill='x',pady=4)
        tk.Entry(path_row,textvariable=executable,bg=BG,fg=FG,insertbackground=FG).pack(side='left',fill='x',expand=True)
        def browse_opend():
            from tkinter import filedialog
            chosen=filedialog.askopenfilename(parent=dialog,title='Выбери Moomoo OpenD',filetypes=[('Программы Windows','*.exe')])
            if chosen: executable.set(chosen); save_opend()
        ttk.Button(path_row,text='Обзор',command=browse_opend).pack(side='right')
        ttk.Button(path_row,text='Сохранить',command=save_opend).pack(side='right')
        ttk.Separator(us).pack(fill='x',pady=8)
        label(us,'Finnhub · новости',font=('Segoe UI',11,'bold')).pack(fill='x')
        value=tk.StringVar(value=str(getattr(self,'finnhub_api_key','') or ''))
        row=tk.Frame(us,bg=PANEL); row.pack(fill='x',pady=6)
        entry=tk.Entry(row,textvariable=value,show='•',bg=BG,fg=FG,insertbackground=FG)
        entry.pack(side='left',fill='x',expand=True,ipady=5)
        visible=tk.BooleanVar(value=False)
        ttk.Checkbutton(row,text='Показать',variable=visible,command=lambda:entry.configure(show='' if visible.get() else '•')).pack(side='right',padx=6)
        def save():
            token=value.get().strip()
            try:
                self._write_saved_credentials({'finnhub':token}); self.finnhub_api_key=token
                messagebox.showinfo('Finnhub','Настройки сохранены.',parent=dialog)
            except Exception as exc: messagebox.showerror('Finnhub',str(exc),parent=dialog)
        ttk.Button(us,text='Сохранить ключ',command=save).pack(anchor='w')
        ttk.Separator(us).pack(fill='x',pady=8)
        label(us,'Автоматический перевод новостей · Google / резервный сервис',font=('Segoe UI',10,'bold')).pack(fill='x')
        label(us,'Публичный API · ключ не требуется').pack(fill='x')
        label(us,'Finviz · поиск гэпов через встроенные веб-страницы').pack(fill='x',pady=5)
        label(crypto,'Binance Futures',font=('Segoe UI',11,'bold')).pack(fill='x')
        label(crypto,'Публичные рыночные данные · API-ключ не требуется').pack(fill='x',pady=6)
        footer=tk.Frame(dialog,bg=BG); footer.pack(fill='x',side='bottom')
        tk.Frame(footer,bg=GRID,height=1).pack(fill='x')
        tk.Label(footer,text='Activity Scanner  /  WORKSPACE',bg=BG,fg='#91a5bd',font=('Segoe UI',9)).pack(side='left',padx=16,pady=12)
        ttk.Button(footer,text='Закрыть',command=dialog.destroy).pack(side='right',padx=16,pady=8)

    def open_finnhub_news_key_dialog(self):
        dialog=tk.Toplevel(self.window)
        dialog.title("Finnhub — API для новостей")
        dialog.geometry("590x225")
        dialog.resizable(False,False)
        dialog.configure(bg=PANEL)
        dialog.transient(self.window)
        dialog.grab_set()
        tk.Label(dialog,text="FINNHUB API KEY",bg=PANEL,fg=FG,
                 font=("Segoe UI",11,"bold")).pack(anchor="w",padx=16,pady=(15,5))
        tk.Label(dialog,text="Создай бесплатный ключ на finnhub.io. Ключ используется только для новостей по выбранному тикеру и хранится в зашифрованном виде Windows.",
                 bg=PANEL,fg="#a5b6ca",wraplength=550,justify="left").pack(anchor="w",padx=16)
        value=tk.StringVar(value=str(getattr(self,"finnhub_api_key","")))
        entry=tk.Entry(dialog,textvariable=value,show="•",bg="#0b1017",fg=FG,
                       insertbackground=FG,relief="flat",font=("Consolas",10))
        entry.pack(fill="x",padx=16,pady=12,ipady=7)
        entry.focus_set()
        def save():
            token=value.get().strip()
            if not token:
                messagebox.showwarning("Finnhub","Вставь API Key.",parent=dialog)
                return
            try:
                self._write_saved_credentials({"finnhub":token})
                self.finnhub_api_key=token
                self.watch_news_status.configure(text="Ключ сохранён",fg="#45d6a0")
                messagebox.showinfo("Finnhub","Ключ сохранён в защищённом хранилище Windows.",parent=dialog)
                dialog.destroy()
                selected=self.watch_tree.selection()
                if selected:
                    self._load_company_news(self.watch_tree.set(selected[0],"Ticker"))
            except Exception as exc:
                messagebox.showerror("Finnhub",f"Не удалось сохранить ключ: {exc}",parent=dialog)
        buttons=tk.Frame(dialog,bg=PANEL); buttons.pack(fill="x",padx=16,pady=(0,12))
        tk.Button(buttons,text="Сохранить",command=save,bg="#234675",fg="#d8e6ff",
                  relief="flat",padx=12,pady=5).pack(side="right")
        tk.Button(buttons,text="Отмена",command=dialog.destroy,bg="#1b2837",fg=FG,
                  relief="flat",padx=12,pady=5).pack(side="right",padx=7)
        entry.bind("<Return>",lambda _event:save())

    def _load_company_news(self, ticker):
        self._news_generation+=1
        generation=self._news_generation
        self._news_ticker=ticker
        self._news_raw=[]
        token=str(getattr(self,"finnhub_api_key","") or "").strip()
        for iid in self.watch_news_tree.get_children():
            self.watch_news_tree.delete(iid)
        self._watch_news_items={}
        self.watch_news_title.configure(text=f"NEWS · {ticker}")
        if not token:
            self.watch_news_status.configure(text="Нужен API Key",fg="#e5b64e")
            self.watch_news_tree.insert("","end",values=("—","Finnhub","Открой ⚙ → Американский рынок и добавь ключ Finnhub","—"))
            return
        self.watch_news_status.configure(text="Загружаю…",fg="#e5b64e")
        def worker():
            try:
                end=datetime.now(__import__("zoneinfo").ZoneInfo("America/New_York")).date()+timedelta(days=1)
                start=end-timedelta(days=7)
                query=urllib.parse.urlencode({"symbol":ticker,"from":start.isoformat(),"to":end.isoformat()})
                req=urllib.request.Request(
                    "https://finnhub.io/api/v1/company-news?"+query,
                    headers={"X-Finnhub-Token":token,"Accept":"application/json",
                             "User-Agent":"ActivityScanner/StockNews"},
                    method="GET")
                with urllib.request.urlopen(req,timeout=20) as response:
                    items=json.loads(response.read().decode("utf-8"))
                if not isinstance(items,list):
                    raise RuntimeError(str(items)[:300])
                # Newest first; avoid empty headlines.
                items=sorted((x for x in items if x.get("headline")),
                             key=lambda x:int(x.get("datetime") or 0),reverse=True)[:100]
                self.window.after(0,lambda:self._show_company_news(ticker,items,None,generation))
            except urllib.error.HTTPError as exc:
                detail=exc.read().decode("utf-8",errors="replace")[:350]
                self.window.after(0,lambda msg=f"Finnhub HTTP {exc.code}: {detail}":self._show_company_news(ticker,[],msg,generation))
            except Exception as exc:
                msg=str(exc)
                self.window.after(0,lambda:self._show_company_news(ticker,[],msg,generation))
        threading.Thread(target=worker,daemon=True,name="FinnhubCompanyNews").start()

    def _show_company_news(self,ticker,items,error,generation):
        if generation != self._news_generation:
            return
        if error:
            self.watch_news_status.configure(text="Ошибка загрузки",fg="#f05260")
            self.watch_news_tree.insert("","end",values=("—","Finnhub",error[:220],"—"))
            return
        seen_titles=set(); seen_urls=set(); seen_ids=set(); self._news_raw=[]
        for item in items:
            title=re.sub(r'[^\w]+',' ',str(item.get('headline','')).casefold()).strip()
            url=str(item.get('url') or '').strip().split('#',1)[0]
            ident=item.get('id')
            if not title or title in seen_titles or (url and url in seen_urls) or (ident and ident in seen_ids): continue
            seen_titles.add(title)
            if url: seen_urls.add(url)
            if ident: seen_ids.add(ident)
            self._news_raw.append(item)
        self._render_news()

    def _render_news(self):
        if not self._news_ticker: return
        from zoneinfo import ZoneInfo
        ny=ZoneInfo('America/New_York'); now=datetime.now(ny); period=self._news_period.get()
        cutoff=now.timestamp()-{'24 часа':86400,'3 дня':259200,'7 дней':604800}.get(period,604800)
        tree=self.watch_news_tree
        for iid in tree.get_children(): tree.delete(iid)
        self._watch_news_items={}; pending=[]
        for item in self._news_raw:
            stamp=int(item.get('datetime') or 0)
            if not stamp: continue
            published_dt=datetime.fromtimestamp(stamp,ny)
            is_today=published_dt.date()==now.date()
            if period=='Сегодня':
                if not is_today: continue
            elif stamp<cutoff:
                continue
            title=str(item.get('headline') or '').replace('\n',' ').strip()
            translated=self._news_translations.get(title)
            catalyst_label, catalyst_tag, _score = classify_gap_catalyst(title, stamp, now)
            time_tag = 'fresh' if now.timestamp()-stamp<=3600 else 'recent' if now.timestamp()-stamp<=86400 else ''
            catalyst_row_tag = 'catalyst_'+catalyst_tag if catalyst_tag in ('strong','medium','weak') else ''
            # Keep today's highlight as the final tag so its green row background remains visible.
            row_tags = (catalyst_row_tag,) if catalyst_row_tag else ()
            iid=tree.insert('','end',values=(published_dt.strftime('%d.%m %H:%M'),str(item.get('source') or 'Finnhub'),translated if self._news_ru.get() and translated else title,catalyst_label),tags=row_tags)
            self._watch_news_items[iid]=str(item.get('url') or '')
            if self._news_ru.get() and title not in self._news_translations and title not in self._news_pending: pending.append((iid,title))
        catalyst_rows = [classify_gap_catalyst(x.get('headline',''), x.get('datetime'), now) for x in self._news_raw if (datetime.fromtimestamp(int(x.get('datetime') or 0),ny).date()==now.date() if period=='Сегодня' else int(x.get('datetime') or 0)>=cutoff)]
        strong_count = sum(1 for x in catalyst_rows if x[1] == 'strong')
        medium_count = sum(1 for x in catalyst_rows if x[1] == 'medium')
        summary = f' · возможные катализаторы: сильных {strong_count}, средних {medium_count}'
        self.watch_news_status.configure(text=f'{len(self._watch_news_items)} новостей · {period}{summary} · ET',fg='#45d6a0' if strong_count or medium_count else '#e5b64e')
        if pending:
            generation=self._news_generation
            for _,title in pending: self._news_pending.add(title)
            def translate():
                for iid,title in pending:
                    if generation!=self._news_generation:
                        self.window.after(0,lambda t=title:self._news_pending.discard(t)); continue
                    result=None
                    # Try Google's public translate endpoint first, then MyMemory.
                    # Neither provider requires an API key. Keep the original headline
                    # whenever both services fail.
                    headers={'User-Agent':'Mozilla/5.0 ActivityScanner/1.0','Accept':'application/json,text/plain,*/*'}
                    try:
                        query=urllib.parse.urlencode({'client':'gtx','sl':'auto','tl':'ru','dt':'t','q':title})
                        req=urllib.request.Request('https://translate.googleapis.com/translate_a/single?'+query,headers=headers)
                        with urllib.request.urlopen(req,timeout=12) as response:
                            data=json.loads(response.read().decode('utf-8'))
                        chunks=data[0] if isinstance(data,list) and data else []
                        translated=''.join(str(part[0]) for part in chunks if isinstance(part,list) and part and part[0])
                        if translated and translated.strip().lower()!=title.strip().lower():
                            result=translated.strip()
                    except Exception:
                        pass
                    if not result:
                        try:
                            query=urllib.parse.urlencode({'q':title,'langpair':'en|ru'})
                            req=urllib.request.Request('https://api.mymemory.translated.net/get?'+query,headers=headers)
                            with urllib.request.urlopen(req,timeout=12) as response:
                                data=json.loads(response.read().decode('utf-8'))
                            candidate=data.get('responseData',{}).get('translatedText')
                            if int(data.get('responseStatus',0))==200 and not data.get('quotaFinished') and candidate and candidate.strip().lower()!=title.strip().lower():
                                result=candidate.strip()
                        except Exception:
                            pass
                    self.window.after(0,lambda t=title,r=result,g=generation:self._news_translation_done(t,r,g))
            threading.Thread(target=translate,daemon=True,name='NewsTranslation').start()

    def _news_translation_done(self,title,result,generation):
        self._news_pending.discard(title)
        if result:
            self._news_translations[title]=result
        if generation!=self._news_generation or not self._news_ru.get(): return
        if result:
            for iid in self.watch_news_tree.get_children():
                if self.watch_news_tree.set(iid,'Headline')==title:
                    self.watch_news_tree.set(iid,'Headline',result)
        else:
            self.watch_news_status.configure(text='Перевод недоступен · оригиналы сохранены',fg='#e5b64e')

    def _open_selected_company_news(self,event=None):
        selection=self.watch_news_tree.selection()
        if selection:
            url=self._watch_news_items.get(selection[0],"")
            if url and url.startswith(("https://","http://")):
                try:
                    webbrowser.open_new_tab(url)
                except Exception as exc:
                    messagebox.showerror('Не удалось открыть новость', str(exc))

    def _watch_copy_ticker(self,iid):
        if not self.watch_tree.exists(iid):
            return
        ticker=self.watch_tree.set(iid,'Ticker').strip().upper()
        if not ticker:
            return
        try:
            self.window.clipboard_clear()
            self.window.clipboard_append(ticker)
            self.window.update_idletasks()
            self.watch_status.configure(text=f'Тикер {ticker} скопирован')
        except Exception as exc:
            self.watch_status.configure(text=f'Не удалось скопировать тикер: {exc}')

    def _watch_mark_menu(self,event):
        iid=self.watch_tree.identify_row(event.y)
        if not iid: return 'break'
        self.watch_tree.selection_set(iid)
        menu=tk.Menu(self.watch_tree,tearoff=False,bg=PANEL,fg=FG)
        menu.add_command(label='Копировать тикер',command=lambda:self._watch_copy_ticker(iid))
        menu.add_separator()
        for name in ('yellow','green'):
            menu.add_command(label='',image=self._watch_mark_images[name],compound='left',command=lambda n=name:self._watch_set_mark(iid,n))
        menu.add_separator()
        menu.add_command(label='Убрать метку',command=lambda:self._watch_set_mark(iid,''))
        try: menu.tk_popup(event.x_root,event.y_root)
        finally: menu.grab_release()
        return 'break'

    def _watch_set_mark(self,iid,name):
        if not self.watch_tree.exists(iid): return
        if name: self._watch_marks[iid]=name
        else: self._watch_marks.pop(iid,None)
        self._watch_apply_mark(iid)
        self._watch_save()

    def _watch_apply_mark(self,iid):
        name=self._watch_marks.get(iid,'')
        self.watch_tree.item(iid,image=self._watch_mark_images.get(name,self._watch_mark_images['']))

    def _watch_file(self):
        return APP_DATA_DIR / 'watchlist.json'

    def _watch_save(self):
        try:
            path=self._watch_file(); path.parent.mkdir(parents=True,exist_ok=True)
            rows=[{'values':list(self.watch_tree.item(i,'values')),'tags':list(self.watch_tree.item(i,'tags'))} for i in self.watch_tree.get_children()]
            tmp=path.with_suffix('.tmp'); tmp.write_text(json.dumps(rows,ensure_ascii=False),encoding='utf-8'); tmp.replace(path)
            marks=path.with_name('watchlist_marks.json'); mt=marks.with_suffix('.tmp'); mt.write_text(json.dumps(self._watch_marks),encoding='utf-8'); mt.replace(marks)
        except OSError as exc:
            self.watch_status.configure(text=f'Ошибка сохранения: {exc}')

    def _watch_restore(self):
        try:
            marks=json.loads(self._watch_file().with_name('watchlist_marks.json').read_text(encoding='utf-8'))
            self._watch_marks={k:v for k,v in marks.items() if v in self._watch_mark_colors}
        except (OSError,ValueError,TypeError,AttributeError): pass
        try:
            rows=json.loads(self._watch_file().read_text(encoding='utf-8'))
            if isinstance(rows,dict):
                self._watch_marks={k:v for k,v in rows.get('marks',{}).items() if v in self._watch_mark_colors}
                rows=rows.get('rows',[])
            for row in rows:
                v=row['values']; ticker=v[0]
                if len(v) in (6,7) and re.fullmatch(r'[A-Z][A-Z0-9.\-]{0,9}',ticker) and not self.watch_tree.exists(ticker):
                    if len(v) == 6:
                        v = list(v[:4]) + ['—'] + list(v[4:])
                    self.watch_tree.insert('','end',iid=ticker,values=v,tags=row.get('tags',[]))
                    self._watch_apply_mark(ticker)
            self.watch_status.configure(text=f'{len(self.watch_tree.get_children())} акций · сохранённые котировки')
        except (OSError,ValueError,TypeError,KeyError,IndexError): pass

    def _watch_add_manual(self):
        ticker=self._watch_manual_symbol.get().strip().upper()
        if not re.fullmatch(r'[A-Z][A-Z0-9.\-]{0,9}',ticker):
            self.watch_status.configure(text='Введи корректный тикер'); return
        self._watch_import(False,manual=ticker)

    def _watch_remove(self,event):
        iid=self.watch_tree.identify_row(event.y)
        if self._watch_busy: return 'break'
        if iid: self.watch_tree.delete(iid)
        self._watch_save()
        self.watch_status.configure(text=f'{len(self.watch_tree.get_children())} акций')
        return 'break'

    def _watch_sort(self,col):
        if col == '#0':
            reverse=self._watch_order.get(col,False)
            self._watch_order[col]=not reverse
            ranks={name:i for i,name in enumerate(('purple','yellow','green','red','blue'))}
            rows=self.watch_tree.get_children()
            def mark_key(i):
                rank=ranks.get(self._watch_marks.get(i,''))
                return (rank is None, 0 if rank is None else (-rank if reverse else rank),
                        self.watch_tree.set(i,'Ticker').casefold())
            for pos,i in enumerate(sorted(rows,key=mark_key)):
                self.watch_tree.move(i,'',pos)
            self._watch_save()
            return
        reverse=not self._watch_order.get(col,False); self._watch_order[col]=reverse
        def key(i):
            v=self.watch_tree.set(i,col)
            if col in ('Ticker','Company'): return v.casefold()
            try:
                x=v.replace(',','').replace('%','').replace('$','').strip(); mult={'K':1e3,'M':1e6,'B':1e9,'T':1e12}
                return float(x[:-1])*mult[x[-1].upper()] if x[-1:].upper() in mult else float(x)
            except (ValueError,IndexError): return float('-inf')
        for pos,i in enumerate(sorted(self.watch_tree.get_children(),key=key,reverse=reverse)): self.watch_tree.move(i,'',pos)

    def _watch_import(self, replace, manual=None):
        """Import symbols from Finviz, then populate market columns from Moomoo OpenD."""
        if self._watch_busy: return
        path = APP_DATA_DIR / 'finviz_live_symbols.json'
        try:
            if manual:
                imported={manual:None}
            else:
                data = json.loads(path.read_text(encoding='utf-8'))
                if (data.get('pid') != getattr(getattr(self, '_finviz_process', None), 'pid', None)
                        or time.time() - data['time'] > 15):
                    raise ValueError('Ожидание свежих данных Finviz')
                pages = data['pages']
                imported = {}
                for direction in ('up', 'down'):
                    page = pages.get(direction, {})
                    if not page.get('ready'):
                        raise ValueError('Оба окна Finviz должны загрузиться')
                    for ticker in page.get('symbols', []):
                        if not re.fullmatch(r'[A-Z][A-Z0-9.\\-]{0,9}', ticker):
                            continue
                        imported[ticker] = direction

                if not imported:
                    raise ValueError('Finviz не передал тикеры')

            # "Добавить" merges with the current list; "Обновить" replaces it.
            if manual:
                symbols=[manual]
            elif replace:
                symbols = list(imported)
            else:
                symbols = list(dict.fromkeys(
                    [self.watch_tree.set(iid, 'Ticker') for iid in self.watch_tree.get_children()]
                    + list(imported)
                ))

            self.watch_status.configure(
                text=f'Получаем котировки Moomoo для {len(symbols)} акций…'
            )
            for button_name in ():
                pass

            def worker():
                try:
                    snapshots = moomoo_us_snapshots(symbols)
                    result = {}
                    for ticker in symbols:
                        snap = snapshots.get(ticker) or {}
                        price = _moomoo_safe_float(snap.get('last_price'))
                        opening = _moomoo_safe_float(snap.get('open_price'))
                        previous = _moomoo_safe_float(snap.get('prev_close_price'))
                        volume = _moomoo_safe_float(snap.get('volume'))

                        gap = ((opening - previous) / previous * 100.0
                               if opening is not None and previous is not None and previous > 0 else None)
                        change = ((price - previous) / previous * 100.0
                                  if price is not None and previous is not None and previous > 0 else None)
                        # Share of the original opening gap that remains unfilled:
                        # 100% at the open, 0% once price reaches/crosses previous close.
                        gap_left = None
                        if (price is not None and opening is not None and previous is not None
                                and previous > 0 and opening != previous):
                            gap_direction = 1.0 if opening > previous else -1.0
                            remaining_distance = (price - previous) * gap_direction
                            gap_left = max(0.0, remaining_distance / abs(opening - previous) * 100.0)

                        def fmt_price(value):
                            return f'${value:,.2f}' if value is not None else '—'

                        def fmt_pct(value):
                            return f'{value:+.2f}%' if value is not None else '—'

                        def fmt_volume(value):
                            if value is None:
                                return '—'
                            amount = float(value)
                            for threshold, suffix in ((1e9, 'B'), (1e6, 'M'), (1e3, 'K')):
                                if abs(amount) >= threshold:
                                    return f'{amount / threshold:.2f}{suffix}'
                            return f'{amount:,.0f}'

                        result[ticker] = (
                            ticker, (str(snap.get('name')).strip() if str(snap.get('name') or '').strip().lower() not in ('','nan','none','<na>','n/a') else '—'),
                            fmt_price(price), fmt_pct(gap),
                            f'{gap_left:.1f}%' if gap_left is not None else '—',
                            fmt_pct(change), fmt_volume(volume)
                        )
                    self.window.after(
                        0, lambda: self._watch_import_done(result, imported, replace, None)
                    )
                except Exception as exc:
                    error = str(exc)
                    self.window.after(
                        0, lambda msg=error: self._watch_import_done({}, imported, replace, msg)
                    )

            self._watch_busy=True
            threading.Thread(target=worker, daemon=True, name='WatchlistMoomooQuotes').start()

        except Exception as exc:
            self.watch_status.configure(text=f'Finviz: {str(exc)[:140]} · список сохранён')

    def _watch_import_done(self, result, imported, replace, error):
        self._watch_busy=False
        if error:
            self.watch_status.configure(
                text=f'Moomoo: {error[:150]} · список не изменён'
            )
            return

        if replace:
            for iid in self.watch_tree.get_children():
                self.watch_tree.delete(iid)

        missing = 0
        for ticker, values in result.items():
            direction = imported.get(ticker)
            if direction is None:
                # A ticker already in the Watchlist is retained on Add.
                direction = 'down' if str(values[3]).startswith('-') else 'up'
                for iid in self.watch_tree.get_children():
                    if self.watch_tree.set(iid, 'Ticker') == ticker:
                        direction = self.watch_tree.item(iid, 'tags')[0] if self.watch_tree.item(iid, 'tags') else 'up'
                        break
            if all(value == '—' for value in values[2:]):
                missing += 1
            if self.watch_tree.exists(ticker):
                self.watch_tree.item(ticker, values=values, tags=(direction,))
            else:
                self.watch_tree.insert('', 'end', iid=ticker, values=values, tags=(direction,))
            self._watch_apply_mark(ticker)

        self.watch_status.configure(
            text=f'{len(self.watch_tree.get_children())} акций · котировки Moomoo'
                 + (f' · нет данных: {missing}' if missing else '')
        )

        self._watch_save()

    def _build_us_chart(self,parent):
        outer=tk.Frame(parent,bg=PANEL); outer.pack(fill='both',expand=True)
        self._us_toolbar=tk.Frame(outer,bg=PANEL)
        self._us_layout=tk.IntVar(value=1); self._us_slots=[]; self._us_active=0
        self._us_layout_controls(self._us_toolbar).pack(side='left')
        self._us_grid=tk.Frame(outer,bg=BG); self._us_grid.pack(fill='both',expand=True)
        self._us_apply_layout(); self.window.after(80,self._us_select_poll)

    def _us_layout_controls(self,parent):
        group=tk.Frame(parent,bg=PANEL)
        tk.Label(group,text='ГРАФИКИ',bg=PANEL,fg='#a5b8ce',font=('Segoe UI',9,'bold')).pack(side='left',padx=(2,8))
        for n in (1,2,4,6):
            control=USControl(group,text=str(n),width=34,height=32,variable=self._us_layout,
                              value=n,kind='layout',command=self._us_apply_layout)
            control.pack(side='left',padx=(0,3))
            self.tooltip(control,f'Показать графиков: {n}')
        return group

    def _us_sync_toolbar(self,event=None):
        if not self._us_slots: return
        slot=self._us_slots[0]
        # Single chart: one row when there is enough room. Multi-chart mode
        # retains the independent controls of every chart and a global selector.
        needed=slot._usc_layout_group.winfo_reqwidth()+slot._usc_actions.winfo_reqwidth()+18
        inline=self._us_layout.get()==1 and slot._usc_bar.winfo_width()>=needed
        if inline:
            if self._us_toolbar.winfo_manager(): self._us_toolbar.pack_forget()
            if not slot._usc_layout_group.winfo_manager():
                slot._usc_layout_group.pack(side='left',before=slot._usc_actions,padx=(0,8))
        else:
            if slot._usc_layout_group.winfo_manager(): slot._usc_layout_group.pack_forget()
            if not self._us_toolbar.winfo_manager():
                self._us_toolbar.pack(fill='x',padx=5,pady=(3,2),before=self._us_grid)

    def _us_apply_layout(self):
        n=self._us_layout.get(); cols=1 if n==1 else 2
        while len(self._us_slots)<n:
            slot=USChartSlot(self,self._us_grid,len(self._us_slots)); self._us_slots.append(slot)
        # Remove inactive cells from uniform groups: Tk treats zero weights
        # as one inside a uniform group, reserving space for hidden cells.
        for slot in self._us_slots:
            slot.container.grid_forget()
        for slot in self._us_slots[n:]:
            _stop_helper(slot._tv_proc); slot._tv_proc=None; slot._tv_hwnd=None; slot._tv_payload=None
        rows=(n+cols-1)//cols
        for i in range(3):
            self._us_grid.grid_rowconfigure(i,weight=1 if i<rows else 0,
                uniform='usrows' if i<rows else '',minsize=0,pad=0)
        for i in range(2):
            self._us_grid.grid_columnconfigure(i,weight=1 if i<cols else 0,
                uniform='uscols' if i<cols else '',minsize=0,pad=0)
        for i,slot in enumerate(self._us_slots[:n]):
            slot.container.grid(row=i//cols,column=i%cols,sticky='nsew',padx=1,pady=1)
        self._us_select(min(self._us_active,n-1))
        self._us_sync_toolbar()

    def _us_select(self,i):
        self._us_active=i
        for j,slot in enumerate(self._us_slots):slot.container.configure(highlightbackground='#528ed2' if i==j else '#344456')

    def _us_select_poll(self):
        try:
            if os.name=='nt':
                down=bool(ctypes.windll.user32.GetAsyncKeyState(1)&0x8000)
                if down and not getattr(self,'_us_mouse_down',False) and self.current_market=='stocks':
                    x,y=self.window.winfo_pointerxy()
                    for i,slot in enumerate(self._us_slots[:self._us_layout.get()]):
                        w=slot.container
                        if w.winfo_ismapped() and w.winfo_rootx()<=x<w.winfo_rootx()+w.winfo_width() and w.winfo_rooty()<=y<w.winfo_rooty()+w.winfo_height():self._us_select(i);break
                self._us_mouse_down=down
        finally:self.window.after(80,self._us_select_poll)

    def _open_us_chart_row(self,event,tree):
        self._us_slots[self._us_active]._open_us_chart_row(event,tree)

    def open_us_chart_module(self):
        try:
            chart_file=Path(__file__).resolve().with_name('us_lightweight_chart.html')
            # Always refresh the HTML so a previous version cannot keep stale chart code.
            chart_file.write_text(CHART_HTML, encoding='utf-8')
            if not chart_file.exists():
                raise FileNotFoundError(str(chart_file))
            if os.name == 'nt':
                os.startfile(str(chart_file))
            else:
                opened=webbrowser.open(chart_file.as_uri(), new=2)
                if not opened:
                    raise RuntimeError('Не удалось открыть браузер по умолчанию.')
        except Exception as exc:
            messagebox.showerror('Не удалось открыть график',
                f'Ошибка запуска графического модуля:\n{exc}\n\n'
                'Проверь, что у программы есть право создавать HTML-файл рядом с собой.')

    def __init__(self,root):
        self.window=root
        root.after(500,self._fullscreen_hotkey_poll)
        self.alpaca_key = ""
        self.alpaca_secret = ""
        self.finnhub_api_key = ""  # Finnhub is used only for company news
        self.twelve_data_api_key = ""
        # Restore saved market-data credentials without depending on removed UI entries.
        try:
            saved_keys = self._read_saved_credentials()
            if "groq" in saved_keys:
                self._remove_saved_credential("groq")
            self.finnhub_api_key = str(saved_keys.get("finnhub", ""))
            self.twelve_data_api_key = ""
        except Exception:
            pass
        self._market_previous_closes = {}
        self._alpaca_ws = None
        self._alpaca_stream_thread = None
        self._alpaca_stream_stop = None
        self._finnhub_ws = None
        self._finnhub_stream_thread = None
        self._finnhub_stream_stop = None
        self._finviz_process=None
        self.finviz_hwnds={}
        self.finviz_hosts={}
        root.protocol('WM_DELETE_WINDOW', self._on_close_app)
        root.title(f'Activity Scanner v{APP_VERSION} | Trading Workspace')
        root.configure(bg=BG)
        try:
            root.state('zoomed')  # Открывать окно развёрнутым на весь экран Windows
        except tk.TclError:
            root.geometry('1250x820')
        shell=tk.Frame(root,bg=BG); shell.pack(fill='both',expand=True)
        # Custom market switcher: compact terminal-style tabs with a clear active state.
        market_bar=tk.Frame(shell,bg='#090e15',height=46,highlightthickness=0)
        market_bar.pack(fill='x'); market_bar.pack_propagate(False)
        tk.Frame(shell,bg='#263342',height=1).pack(fill='x')
        market_body=tk.Frame(shell,bg=BG); market_body.pack(fill='both',expand=True)
        self.crypto_page=tk.Frame(market_body,bg=BG)
        self.us_page=tk.Frame(market_body,bg=BG)
        for page in (self.crypto_page,self.us_page):
            page.place(relx=0,rely=0,relwidth=1,relheight=1)
        self.market_buttons={}
        self._market_selection=tk.StringVar(master=root,value="stocks")
        brand=tk.Frame(market_bar,bg='#090e15'); brand.pack(side='left',fill='y',padx=(12,8))
        logo=tk.Canvas(brand,width=30,height=30,bg='#090e15',highlightthickness=0); logo.pack(side='left')
        logo.create_polygon(3,25,12,5,17,5,27,25,21,25,14.5,12,9,25,fill='#3478f6')
        logo.create_polygon(10,21,20,21,17,26,8,26,fill='#00c9a7')
        tk.Label(brand,text='ACTIVITY SCANNER',bg='#090e15',fg=FG,font=('Segoe UI',12,'bold'),padx=6).pack(side='left',fill='y')
        def show_market(which):
            {'stocks':self.us_page,'crypto':self.crypto_page}[which].lift()
            self._market_selection.set(which)
            previous_market = getattr(self, "current_market", None)
            self.current_market=which
            if which == 'stocks' and previous_market != 'stocks':
                root.after(450, self.open_finviz_pair)
                root.after(250, self.refresh_market_overview)
        self.show_market=show_market
        for key,label,width in (('stocks','Американский рынок',192),('crypto','Crypto',94)):
            # Include DPI-scaled font metrics, so long captions never clip.
            width=max(width,tkfont.Font(font=('Segoe UI',10,'bold')).measure(label)+30)
            button=USControl(market_bar,text=label,width=width,height=34,
                             variable=self._market_selection,value=key,kind='layout',
                             command=lambda k=key:show_market(k))
            button.pack(side='left',padx=(5,0),pady=6)
            self.market_buttons[key]=button
        settings_button=USControl(market_bar,width=38,height=34,kind='settings',command=self.open_workspace_settings)
        settings_button.pack(side='right',padx=8,pady=6)
        self.tooltip(settings_button,'Настройки программы')
        us_style=ttk.Style()
        us_style.theme_use('clam')
        us_header=tk.Frame(self.us_page,bg=BG)
        us_header.pack(fill='x',padx=18,pady=(14,8))
        tk.Label(us_header,text='АМЕРИКАНСКИЙ РЫНОК',bg=BG,fg=FG,
                 font=('Segoe UI',13,'bold')).pack(side='left')
        self.us_finviz_status=tk.Label(us_header,text='● FINVIZ: ГОТОВ К ЗАПУСКУ',
                 bg=BG,fg='#e5b64e',font=('Segoe UI',9,'bold'))
        # Keep status widget for existing callbacks; omit it from the header.
        check_updates=USControl(us_header,text='Проверить обновления',width=174,height=28,command=lambda:self.check_for_updates(silent=False))
        check_updates.pack(side='right',padx=(0,6)); self.tooltip(check_updates,'Проверить новую версию программы')
        configure_updates=USControl(us_header,text='Канал обновлений',width=174,height=28,command=self.configure_github_updates)
        configure_updates.pack(side='right',padx=(0,6)); self.tooltip(configure_updates,'Настройки GitHub-обновлений')
        tk.Frame(self.us_page,bg=GRID,height=1).pack(fill='x',padx=14)
        us_content=tk.Frame(self.us_page,bg=BG)
        us_content.pack(fill='both',expand=True,padx=12,pady=4)
        self._us_workspace=tk.Frame(us_content,bg=BG)
        self._us_workspace.pack(fill='both',expand=True)
        self._us_split=tk.PanedWindow(
            self._us_workspace,orient='horizontal',bg=GRID,sashwidth=3,
            sashrelief='flat',bd=0,showhandle=False,opaqueresize=True
        )
        self._us_split.pack(fill='both',expand=True)
        self._layout_file=APP_DATA_DIR/'activity_scanner_layout.json'
        _migrate_legacy_file(Path(__file__).resolve().with_name('activity_scanner_layout.json'), self._layout_file)
        try:
            self._layout_settings=json.loads(self._layout_file.read_text(encoding='utf-8'))
        except Exception:
            self._layout_settings={}
        def save_us_split(event=None):
            try:
                total=max(1,self._us_split.winfo_width())
                sash=self._us_split.sash_coord(0)[0]
                self._layout_settings['us_split_ratio']=max(0.25,min(0.75,sash/total))
                self._layout_file.parent.mkdir(parents=True,exist_ok=True)
                self._layout_file.write_text(json.dumps(self._layout_settings,ensure_ascii=False,indent=2),encoding='utf-8')
            except Exception:
                pass
        self._us_split.bind('<ButtonRelease-1>',save_us_split,add='+')
        left_panel=tk.Frame(self._us_split,bg=BG)
        self._us_split.add(left_panel,stretch='always',minsize=380)
        # Vertical splitter lets the user resize Market Overview versus the scanner tables.
        # Its panes must be direct children of the PanedWindow (not left_panel).
        self._left_stack=tk.PanedWindow(left_panel,orient='vertical',bg=GRID,sashwidth=4,
                                        sashrelief='flat',bd=0,showhandle=False,opaqueresize=True)
        self._left_stack.pack(fill='both',expand=True)
        # Market Overview: independent quote cards. Finviz embedding below is untouched.
        # Wall Street Pro: one compact strip; original sparkline renderer retained.
        market_overview = tk.Frame(self._left_stack,bg='#101419',highlightthickness=1,
                                   highlightbackground='#303943',padx=8,pady=1)
        overview_head = tk.Frame(market_overview,bg='#101419')
        overview_head.pack(fill='x')
        tk.Label(overview_head,text='MARKET OVERVIEW',bg='#101419',fg='#d1dbe7',
                 font=('Segoe UI',10,'bold')).pack(side='left')
        self.market_overview_button = tk.Button(
            overview_head,text='↻',command=self.refresh_market_overview,
            bg='#181e25',fg='#d1dbe7',activebackground='#303943',
            activeforeground='#ffffff',relief='flat',bd=0,width=3,
            font=('Segoe UI Symbol',10,'bold'),padx=2,pady=0,cursor='hand2')
        self.market_overview_button.pack(side='right')
        self.us_clock_label = tk.Label(overview_head,bg='#101419',fg='#aab4c3',font=('Consolas',9))
        self.us_clock_label.pack(side='right',padx=(4,8))
        self.market_overview_status = tk.Label(
            market_overview,text='Ожидание обновления котировок',bg='#101419',
            fg='#91a5bd',font=('Segoe UI',8),anchor='w',justify='left')
        # Keep the status widget for existing refresh callbacks, but do not display it.
        session_bar = tk.Frame(market_overview,bg='#101419')
        session_bar.pack(fill='x')
        self.us_session_label = tk.Label(session_bar,bg='#101419',font=('Segoe UI',10,'bold'),padx=0,pady=0)
        self.us_session_label.pack(side='left')
        self.us_countdown_label = tk.Label(session_bar,bg='#101419',fg='#f1f5f9',font=('Consolas',13,'bold'),padx=0,pady=0)
        self.us_countdown_label.pack(side='right')
        self.us_countdown_caption = tk.Label(session_bar,bg='#101419',fg='#91a5bd',font=('Segoe UI',9),padx=0,pady=0)
        self.us_countdown_caption.pack(side='right',padx=(2,6))
        self.us_session_scale = tk.Canvas(market_overview,bg='#101419',height=20,highlightthickness=0,bd=0)
        self.us_session_scale.pack(fill='x',pady=(0,2))
        self._us_scale_state = None
        self.us_session_scale.bind('<Configure>',lambda e:self._draw_us_session_scale())
        overview_cards = tk.Frame(market_overview,bg='#303943',highlightthickness=0)
        overview_cards.pack(fill='x')
        self.market_overview_values = {}
        self.market_sparklines = {}
        self._spark_data = {}
        self._spark_attempt = 0.0
        for col, (symbol, caption) in enumerate((
            ('SPY','S&P 500 ETF'),('QQQ','NASDAQ-100 ETF'),
            ('DIA','DOW JONES ETF')
        )):
            # Keep the existing spark canvas background, width, height and renderer.
            card = tk.Frame(overview_cards,bg='#172230',padx=12,pady=3,highlightthickness=0)
            card.grid(row=0,column=col,sticky='nsew',padx=(0 if col==0 else 1,0))
            overview_cards.grid_columnconfigure(col,weight=1,uniform='market_cards')
            top = tk.Frame(card,bg='#172230')
            top.pack(fill='x')
            tk.Label(top,text=symbol,bg='#172230',fg=FG,
                     font=('Segoe UI',10,'bold')).pack(side='left')
            tk.Label(top,text=caption,bg='#172230',fg='#91a5bd',
                     font=('Segoe UI',8)).pack(side='right')
            spark = tk.Canvas(card,bg='#172230',width=105,height=48,highlightthickness=0,bd=0)
            spark.pack(side='right',fill='y',padx=(4,0))
            self.market_sparklines[symbol] = spark
            spark.bind('<Configure>',lambda e,sym=symbol:self._draw_market_spark(sym))
            price_label = tk.Label(card,text='—',bg='#172230',fg=FG,
                                   font=('Segoe UI',22,'bold'))
            price_label.pack(anchor='w')
            change_label = tk.Label(card,text='Ожидание данных',bg='#172230',
                                    fg='#aab4c3',font=('Segoe UI',11,'bold'))
            change_label.pack(anchor='w')
            self.market_overview_values[symbol] = (price_label,change_label)
        self._update_us_session_clock()
        self._left_stack.add(market_overview,stretch='never',minsize=118)
        finviz_panel=tk.Frame(self._left_stack,bg=PANEL,highlightthickness=0,padx=6,pady=5)
        self._finviz_panel=finviz_panel
        self._left_stack.add(finviz_panel,stretch='always',minsize=220)
        def save_left_stack_split(event=None):
            try:
                total=max(1,self._left_stack.winfo_height())
                sash=self._left_stack.sash_coord(0)[1]
                self._layout_settings['left_stack_ratio']=max(0.16,min(0.48,sash/total))
                self._layout_file.parent.mkdir(parents=True,exist_ok=True)
                self._layout_file.write_text(json.dumps(self._layout_settings,ensure_ascii=False,indent=2),encoding='utf-8')
            except Exception:
                pass
        self._left_stack.bind('<ButtonRelease-1>',save_left_stack_split,add='+')
        watch_panel=tk.Frame(self._us_split,bg=PANEL,highlightthickness=0,padx=8,pady=7)
        self._us_split.add(watch_panel,stretch='always',minsize=350)
        self.scan_source=tk.StringVar(value='Moomoo')
        self._build_us_scanner_workspace(watch_panel)
        self.finviz_hosts={}
        self._finviz_open={'up':False,'down':False}
        headers=tk.Frame(finviz_panel,bg=PANEL); headers.pack(fill='x')
        body=tk.Frame(finviz_panel,bg=PANEL); body.pack(fill='both',expand=True)
        self._finviz_overlay_body=body
        self._build_us_chart(body)
        for direction, title, title_bg, title_fg in (
            ('up','FINVIZ — GAP UP','#14231f','#65dfc5'),
            ('down','FINVIZ — GAP DOWN','#261e26','#ff8790')):
            top=tk.Frame(headers,bg=title_bg,height=32 if direction=='up' else 24); top.pack(fill='x',pady=(0,2)); top.pack_propagate(False)
            tk.Frame(top,bg=title_fg,width=2).pack(side='left',fill='y')
            tk.Label(top,text=title,bg=title_bg,fg=title_fg,font=('Segoe UI',9,'bold'),padx=9).pack(side='left',fill='y')
            if direction == 'up':
                self._finviz_toggle_button=USControl(top,text='Показать Finviz ▾',width=145,height=28,command=self._toggle_finviz_overlay)
                self._finviz_toggle_button.pack(side='right',padx=3)
                self.tooltip(self._finviz_toggle_button,'Показать или скрыть оба списка Finviz')
                refresh=USControl(top,width=34,height=28,kind='refresh',command=self._refresh_finviz_page)
                refresh.pack(side='right',padx=3); self.tooltip(refresh,'Обновить списки Finviz')
            host=tk.Frame(body,bg='#111923',bd=0,highlightthickness=0)
            self.finviz_hosts[direction]=host
            host.bind('<Configure>',lambda e,d=direction:self._resize_finviz_window(d),add='+')
        def set_us_workspace_split(attempt=0):
            try:
                self._us_split.update_idletasks()
                height=self._us_split.winfo_width()
                panes=self._us_split.panes()
                if height>520 and len(panes)>=2:
                    ratio=float(self._layout_settings.get('us_split_ratio',0.5))
                    ratio=max(0.25,min(0.75,ratio))
                    self._us_split.sash_place(0,int(height*ratio),0)
                    for direction in ('up','down'):
                        self._resize_finviz_window(direction)
                elif attempt<30:
                    self.window.after(150,lambda:set_us_workspace_split(attempt+1))
            except tk.TclError:
                pass
        self.window.after(550,set_us_workspace_split)
        def set_left_stack_split(attempt=0):
            try:
                self._left_stack.update_idletasks()
                total=self._left_stack.winfo_height()
                if total>360 and len(self._left_stack.panes())>=2:
                    ratio=float(self._layout_settings.get('left_stack_ratio',0.23))
                    ratio=max(0.16,min(0.48,ratio))
                    self._left_stack.sash_place(0,0,int(total*ratio))
                elif attempt<30:
                    self.window.after(150,lambda:set_left_stack_split(attempt+1))
            except tk.TclError:
                pass
        self.window.after(650,set_left_stack_split)
        def set_watch_news_split(attempt=0):
            try:
                pane=self.watch_news_split
                pane.update_idletasks()
                total=pane.winfo_height()
                if total>320:
                    pane.sash_place(0,0,max(170,min(total-135,int(total*0.65))))
                elif attempt<30:
                    self.window.after(150,lambda:set_watch_news_split(attempt+1))
            except tk.TclError:
                pass
        self.window.after(750,set_watch_news_split)

        root.after(100,self._start_opend_automatically)
        root.after(1800,self._rank_tick)
        show_market('stocks')
        root=self.crypto_page
        self.root=root; root.configure(bg=BG); self.q=queue.Queue(); self.history_q=queue.Queue(); self.history_pool=ThreadPoolExecutor(max_workers=3,thread_name_prefix='CryptoHistory'); self._daily_history_ready=set(); self.symbols=None; self.busy=False; self.g=0; self.page=0; self.pages=1; self.cards={}; self.windows=[]; self.active_chart=None; self.feed=LiveFeed()
        self.ray_mode=tk.BooleanVar(value=False); self.magnet=tk.IntVar(value=2); self.ray_file=APP_DATA_DIR/'activity_rays.json'; _migrate_legacy_file(Path(__file__).resolve().with_name('activity_rays.json'), self.ray_file); self.rays={}
        try:
            raw=json.loads(self.ray_file.read_text(encoding='utf-8')); self.rays={k:[[int(t),float(p)] for t,p in v if math.isfinite(float(p))] for k,v in raw.items()}
        except FileNotFoundError:pass
        except Exception as e:messagebox.showwarning('Лучи',f'Не удалось прочитать лучи: {e}')
        s=ttk.Style(); s.theme_use('clam'); s.configure('.',background=BG,foreground=FG,fieldbackground=PANEL); s.configure('TButton',padding=(8,4),background='#1b2837',bordercolor='#344456'); s.map('TButton',background=[('pressed','#344456'),('active','#263342')],foreground=[('active','#8cbcff')]); s.configure('TCheckbutton',indicatorcolor=PANEL); s.map('TCheckbutton',indicatorcolor=[('selected','#00c9a7')]); s.configure('TCombobox',fieldbackground=PANEL,foreground=FG,arrowcolor=FG); s.map('TCombobox',fieldbackground=[('readonly',PANEL)],foreground=[('readonly',FG)],selectbackground=[('readonly',PANEL)],selectforeground=[('readonly',FG)]); s.configure('TNotebook',borderwidth=0,tabmargins=0); s.configure('TNotebook.Tab',borderwidth=0,lightcolor=BG,darkcolor=BG,bordercolor=BG,background=PANEL,foreground=FG,padding=(10,3)); s.map('TNotebook.Tab',background=[('selected','#344456'),('active','#263342')],foreground=[('selected','#9bcdf5')]); root.option_add('*TCombobox*Listbox.background',PANEL); root.option_add('*TCombobox*Listbox.foreground',FG)
        for orientation in ('Vertical', 'Horizontal'):
            name = f'US.{orientation}.TScrollbar'
            s.configure(name, background='#414a54', troughcolor='#111923', bordercolor='#111923', lightcolor='#414a54', darkcolor='#414a54', arrowcolor='#aab4c3', arrowsize=11)
            s.map(name, background=[('active','#596572'),('pressed','#687582')])
        # Yahoo-inspired dark controls, including default dialog scrollbars.
        for name in ('Vertical.TScrollbar', 'Horizontal.TScrollbar', 'US.Vertical.TScrollbar', 'US.Horizontal.TScrollbar'):
            s.configure(name, background='#414a54', troughcolor=BG, bordercolor=BG,
                        lightcolor='#414a54', darkcolor='#414a54', arrowcolor='#91a5bd', arrowsize=10, width=12)
        for name in ('TEntry', 'TCombobox'):
            s.configure(name, fieldbackground='#172433', foreground=FG, bordercolor='#344456',
                        lightcolor='#344456', darkcolor='#344456', insertcolor=FG, padding=3)
        s.configure('TProgressbar', troughcolor='#172433', background='#00c9a7',
                    bordercolor='#263342', lightcolor='#00c9a7', darkcolor='#00c9a7')
        s.configure('Treeview', background=PANEL, fieldbackground=PANEL, foreground=FG,
                    borderwidth=0, bordercolor=GRID, lightcolor=PANEL, darkcolor=PANEL, rowheight=25, font=('Segoe UI',10))
        s.configure('Treeview.Heading', background='#1b2837', foreground=FG,
                    bordercolor=GRID, lightcolor='#1b2837', darkcolor='#1b2837', relief='flat', font=('Segoe UI',10,'bold'), padding=(5,6))
        s.map('Treeview', background=[('selected','#244c83')], foreground=[('selected','#ffffff')])
        s.configure('Watch.Treeview', rowheight=25, font=('Segoe UI',10), background=PANEL, fieldbackground=PANEL, foreground=FG, borderwidth=0)
        s.map('Watch.Treeview', background=[('selected','#233b57')], foreground=[('selected','#ffffff')])
        s.configure('TRadiobutton', indicatorcolor='#172433', foreground=FG, background=PANEL)
        s.map('TRadiobutton', indicatorcolor=[('selected','#9bcdf5')], background=[('active','#1b2837')])
        # Re-apply US table colors AFTER switching ttk to clam.
        # The widget is created earlier; theme_use('clam') resets named styles.
        s.configure('USGap.Treeview',
                    background=PANEL, foreground=FG, fieldbackground=PANEL,
                    rowheight=24, borderwidth=0, font=('Segoe UI',9))
        s.configure('USGap.Treeview.Heading',
                    background='#1b2837', foreground=FG,
                    font=('Segoe UI',8,'bold'), relief='flat', bordercolor=GRID, lightcolor='#1b2837', darkcolor='#1b2837')
        s.map('USGap.Treeview',
              background=[('selected','#244c83')],
              foreground=[('selected','#ffffff')])

        # Flat terminal controls; keep all existing commands and data paths.
        s.configure('.', font=('Segoe UI',9))
        s.configure('TButton', relief='flat', borderwidth=0, padding=(8,4), lightcolor='#1b2837', darkcolor='#1b2837')
        s.map('TButton', foreground=[('disabled','#75808c'),('active',FG)], background=[('disabled',PANEL),('pressed','#394858'),('active','#253d55')])
        s.configure('Source.TRadiobutton', indicatoron=False, padding=(12,5), relief='flat', borderwidth=0, background='#1b2837', foreground=FG)
        s.layout('Source.TRadiobutton', [('Radiobutton.padding', {'sticky':'nswe','children':[('Radiobutton.label', {'sticky':'nswe'})]})])
        s.map('Source.TRadiobutton', background=[('selected','#244c83'),('active','#253d55')], foreground=[('selected','#9bcdf5')])
        for orient in ('Vertical','Horizontal'):
            axis='ns' if orient=='Vertical' else 'we'
            for name in (f'{orient}.TScrollbar',f'US.{orient}.TScrollbar'):
                s.layout(name, [(f'{orient}.Scrollbar.trough', {'sticky':'nswe','children':[(f'{orient}.Scrollbar.thumb', {'sticky':'nswe'})]})])
                s.configure(name, relief='flat', borderwidth=0, width=8, arrowsize=8, troughcolor=BG, background='#344456', lightcolor='#344456', darkcolor='#344456')
        s.configure('USGap.Treeview', rowheight=28, font=('Segoe UI',10), relief='flat', bordercolor=PANEL, lightcolor=PANEL, darkcolor=PANEL)
        s.configure('USGap.Treeview.Heading', padding=(4,5))
        # Override clam's light hover/pressed heading colors.
        for heading_style in ('Treeview.Heading', 'USGap.Treeview.Heading', 'Market.Treeview.Heading'):
            heading_colors = [('pressed', '#394858'), ('active', '#253d55'), ('!disabled', '#1b2837')]
            s.map(heading_style, background=heading_colors, lightcolor=heading_colors,
                  darkcolor=heading_colors, bordercolor=heading_colors,
                  foreground=[('!disabled', FG)])
        s.configure('TNotebook.Tab', padding=(12,5))
        s.map('TNotebook.Tab',background=[('selected','#244c83'),('active','#253d55')],foreground=[('selected','#d8eaff')])
        s.configure('RankFilter.TEntry',fieldbackground='#293440',foreground=FG,bordercolor='#62758a',lightcolor='#62758a',darkcolor='#62758a',padding=3)
        self.window.option_add('*Entry.background','#172433')
        self.window.option_add('*Entry.foreground',FG)
        self.window.option_add('*Entry.insertBackground',FG)
        self.max_distance=3.0; self.minimum=tk.StringVar(value='0'); self.min_volume=tk.StringVar(value='0'); self.rvol_min=tk.StringVar(value='2'); self.rvol_scores={}; self.volume_events={}; self.volume_marks={}; self.candle_cache={}; self._cache_used={}; self.view_cache={}; self.tab_cache={}; self.analytics_busy=False; self.analytics_lock=threading.Lock(); self.analytics_pool=ThreadPoolExecutor(max_workers=2,thread_name_prefix='CryptoAnalytics'); self.chart_pool=ThreadPoolExecutor(max_workers=6,thread_name_prefix='CryptoCharts'); self.prefetch_pool=ThreadPoolExecutor(max_workers=2,thread_name_prefix='CryptoPrefetch'); self.preview_q=queue.Queue()
        self.tf=tk.StringVar(value='1m'); self.number=tk.StringVar(value='12'); self.history=tk.StringVar(value='500'); self.overview_sort='quoteVolume'; self.overview_sort_desc=True; self.crypto_market_sort=self._layout_settings.get('crypto_market_sort','change'); self.crypto_market_sort=self.crypto_market_sort if self.crypto_market_sort in ('change','count','quoteVolume') else 'change'; self.overview_selected='BTCUSDT'; self.overview_rows=[]; self.overview_chart=None; self.overview_prefetch=set(); self._tf_prefetch_busy=False; self._tf_prefetch_results=queue.Queue(); self._tf_prefetch_retry={}
        top=tk.Frame(root,bg=BG,height=34); top.pack(fill='x'); top.pack_propagate(False)
        tk.Label(top,text='BINANCE FUTURES',font=('Segoe UI',10,'bold'),bg=BG,fg=FG).pack(side='left',padx=10)
        self.live_status=tk.StringVar(value='● Подключение'); self.live_label=tk.Label(top,textvariable=self.live_status,bg=BG,fg='#91a5bd',font=('Segoe UI',9,'bold')); self.live_label.pack(side='right',padx=10)
        tk.Frame(root,bg=GRID,height=1).pack(fill='x')
        controls=tk.Frame(root,bg=BG,height=36); controls.pack(fill='x'); controls.pack_propagate(False)
        for value in ('1m','5m','15m','30m','1h','1d'):
            btn=USControl(controls,text='1D' if value=='1d' else value,width=48,height=30,
                          variable=self.tf,value=value,kind='layout',command=self.reset)
            btn.pack(side='left',padx=(3,0),pady=3)
        def action(parent,kind,command,hint):
            w=USControl(parent,width=34,height=30,kind=kind,command=command)
            w.pack(side='right',padx=(0,4),pady=3); self.tooltip(w,hint); return w
        self.fullscreen=False
        def full():
            self.fullscreen=not self.fullscreen; self.window.attributes('-fullscreen',self.fullscreen)
        self.window.bind('<F11>',lambda e:full()); self.window.bind('<Escape>',lambda e:(setattr(self,'fullscreen',False),self.window.attributes('-fullscreen',False),self.ray_mode.set(False)))
        action(controls,'fullscreen',full,'Полноэкранный режим (F11)')
        action(controls,'settings',self.settings,'Настройки фильтра и истории')
        action(controls,'refresh',self.reset,'Обновить')
        layout=_us_dropdown(controls,self.number,('4','6','9','12'),self.reset,width=66,height=30)
        layout.pack(side='right',padx=(0,8),pady=3)
        self.tooltip(layout,'Количество графиков')
        tk.Frame(root,bg=GRID,height=1).pack(fill='x')
        workspace=tk.Frame(root,bg=BG); workspace.pack(fill='both',expand=True)
        sidebar=tk.Frame(workspace,bg=BG,width=1)

        # Drawing tools are provided by each TradingView chart.
        tk.Frame(sidebar,bg=GRID,height=1).pack(fill='x',padx=5,pady=5)

        tk.Frame(workspace,bg=GRID,width=1).pack(side='left',fill='y')
        self.status=tk.StringVar(value='Подключение…'); self.tabs=FlatTabs(workspace); self.tabs.pack(side='left',fill='both',expand=True); self.frames=[]
        for name in ['Рынок','Обзор рынка']:
            f=tk.Frame(self.tabs.body,bg=BG,bd=0,highlightthickness=0); self.tabs.add(f,text=name); self.frames.append(f)
            if name=='Рынок': self._build_market_sort_menu()
        overview=self.frames[1]
        split=tk.PanedWindow(overview,orient='horizontal',bg=GRID,sashwidth=4,bd=0,showhandle=False)
        split.pack(fill='both',expand=True)
        left=tk.Frame(split,bg=BG); right=tk.Frame(split,bg=PANEL,width=360); right.pack_propagate(False)
        split.add(left,stretch='always',minsize=400); split.add(right,minsize=220)
        self.overview_chart_host=left
        hdr=tk.Frame(right,bg=PANEL); hdr.pack(fill='x',padx=6,pady=(6,3))
        tk.Label(hdr,text='ВСЕ МОНЕТЫ USDT-M',bg=PANEL,fg=FG,font=('Segoe UI',10,'bold')).pack(side='left')
        tk.Label(hdr,text='Сортировка: нажми на заголовок',bg=PANEL,fg='#91a5bd',font=('Segoe UI',8)).pack(side='right')
        style=ttk.Style(); style.configure('Market.Treeview',background=PANEL,foreground=FG,fieldbackground=PANEL,rowheight=24,borderwidth=0,font=('Segoe UI',9)); style.configure('Market.Treeview.Heading',background='#1b2837',foreground=FG,font=('Segoe UI',8,'bold')); style.map('Market.Treeview',background=[('selected','#244c83')],foreground=[('selected','#ffffff')])
        cols=('symbol','quoteVolume','count','change')
        self.market_tree=ttk.Treeview(right,columns=cols,show='headings',style='Market.Treeview')
        for col,label,width,anchor in [('symbol','МОНЕТА',100,'w'),('quoteVolume','ОБОРОТ 24Ч',105,'e'),('count','СДЕЛКИ 24Ч',90,'e'),('change','ИЗМ. 24Ч',80,'e')]:
            self.market_tree.heading(col,text=label,command=lambda c=col:self.sort_overview(c)); self.market_tree.column(col,width=width,anchor=anchor,stretch=(col=='symbol'))
        sy=ttk.Scrollbar(right,orient='vertical',command=self.market_tree.yview); self.market_tree.configure(yscrollcommand=sy.set); self.market_tree.pack(side='left',fill='both',expand=True,padx=(6,0),pady=(0,6)); sy.pack(side='right',fill='y',pady=(0,6))
        self.market_tree.bind('<<TreeviewSelect>>',self.overview_select)
        # Apply the requested proportions only after the Overview tab is mapped.
        # The tab is initially hidden, so an early sash_place() is ignored by Tk.
        self.overview_split=split
        def set_overview_split(attempt=0):
            try:
                root.update_idletasks()
                width=split.winfo_width()
                if not split.winfo_ismapped() or width < 600:
                    if attempt < 40:
                        root.after(150,lambda:set_overview_split(attempt+1))
                    return
                list_width=max(190,min(500,int(width*0.15)))
                split.sash_place(0,width-list_width,0)
            except tk.TclError:
                pass
        self.set_overview_split=set_overview_split
        def on_tab_changed(_=None):
            self.reset()
            if self.tabs.index('current') == 1:
                root.after(80,set_overview_split)
                root.after(250,set_overview_split)
        self.tabs.bind('<<NotebookTabChanged>>',on_tab_changed)
        root.after(800,set_overview_split)
        tk.Frame(root,bg='#263342',height=1).pack(fill='x')
        bottom=tk.Frame(root,bg=BG); bottom.pack(fill='x')
        prev_page=USControl(bottom,text='←',width=30,height=24,command=lambda:self.move(-1))
        prev_page.pack(side='left',padx=(6,2),pady=2); self.tooltip(prev_page,'Предыдущая страница')
        self.page_label=tk.StringVar()
        tk.Label(bottom,textvariable=self.page_label,bg=BG,fg='#aab8ca',font=('Segoe UI',9)).pack(side='left',padx=8)
        next_page=USControl(bottom,text='→',width=30,height=24,command=lambda:self.move(1))
        next_page.pack(side='left',padx=2,pady=2); self.tooltip(next_page,'Следующая страница')
        tk.Label(bottom,textvariable=self.status,bg=BG,fg='#aab8ca',font=('Segoe UI',9)).pack(side='right',padx=8)
        root.after(100,self.poll); root.after(200,self.live_tick); root.after(200,self.refresh); root.after(10000,self.tick); root.after(2500,self.prefetch_timeframes); root.after(12000,self.prefetch_deep_history); root.after(3500,lambda:self.check_for_updates(silent=True))
    @staticmethod
    def _rank_crypto_market(rows,sort):
        if sort=='count': key=lambda r:r[2]
        elif sort=='quoteVolume': key=lambda r:r[4]
        else: key=lambda r:abs(r[1])
        return sorted(rows,key=key,reverse=True)

    def _build_market_sort_menu(self):
        self.market_sort_var=tk.StringVar(master=self.tabs,value=self.crypto_market_sort)
        menu=tk.Menu(self.tabs.bar,tearoff=False,bg='#172433',fg=FG,
                     activebackground='#244c83',activeforeground=FG,
                     relief='flat',bd=1,font=('Segoe UI',10))
        for label,value in (('% Цена','change'),('Сделки','count'),('Оборот','quoteVolume')):
            menu.add_radiobutton(label=label,value=value,variable=self.market_sort_var,
                                 command=self._apply_market_sort)
        def show():
            try: menu.tk_popup(control.winfo_rootx(),control.winfo_rooty()+control.winfo_height())
            finally: menu.grab_release()
        control=USControl(self.tabs.bar,text='▾',width=26,height=28,command=show)
        control.pack(side='left',padx=(1,0),pady=2)
        control.bind('<Down>',lambda e:(show(),'break')[1])
        self.tooltip(control,'Сортировка рынка: % Цена, Сделки, Оборот')
        self.market_sort_menu=menu
        self.market_sort_button=control

    def _apply_market_sort(self):
        choice=self.market_sort_var.get()
        if choice not in ('change','count','quoteVolume'):return
        changed=choice!=self.crypto_market_sort
        self.crypto_market_sort=choice
        if changed:
            self._layout_settings['crypto_market_sort']=choice
            try:
                self._layout_file.parent.mkdir(parents=True,exist_ok=True)
                self._layout_file.write_text(json.dumps(self._layout_settings,ensure_ascii=False,indent=2),encoding='utf-8')
            except OSError:pass
            # Previous market pages use a different ranking; candle caches stay intact.
            for key in list(self.tab_cache):
                if key[0]==0:self.tab_cache.pop(key,None)
        if self.tabs.index('current')!=0:
            self.tabs.select(0)
        elif changed:
            self.page=0; self.g+=1
            self.status.set('Сортировка рынка…')
            self.refresh()

    def sort_overview(self,column):
        # First click on a new column sorts descending; repeated clicks reverse direction.
        if self.overview_sort == column:
            self.overview_sort_desc = not self.overview_sort_desc
        else:
            self.overview_sort = column
            self.overview_sort_desc = True
        self.update_overview_table(self.overview_rows)
    def overview_select(self,event=None):
        sel=self.market_tree.selection()
        if not sel:return
        symbol=sel[0]
        if symbol==self.overview_selected:return
        self.overview_selected=symbol
        # Show cached candles immediately; the regular background refresh fills in newer data.
        cached=self.candle_cache.get((symbol,self.tf.get()))
        row=next((r for r in self.overview_rows if r[0]==symbol),None)
        if cached and row:
            self.render_overview_chart(self.tf.get(),[(row,cached,None)])
        if not cached and row:
            key=(symbol,self.tf.get())
            def disk_preview():
                data=crypto_db_read(key,int(1000))
                if data:self.root.after(0,lambda:self._overview_disk_preview(key,row,data))
            self.prefetch_pool.submit(disk_preview)
        self.tab_cache.clear(); self.reset()

    def _overview_disk_preview(self,key,row,data):
        if self.overview_selected!=key[0] or self.tf.get()!=key[1] or self.tabs.index('current')!=1:return
        if self.candle_cache.get(key):return
        self.candle_cache[key]=data
        self.render_overview_chart(key[1],[(row,data,None)])

    def prefetch_timeframes(self):
        # Tk state and RAM cache are accessed only on the UI thread here.
        try:
            while True:
                try:key,data=self._tf_prefetch_results.get_nowait()
                except queue.Empty:break
                self._tf_prefetch_busy=False
                if data and key not in self.candle_cache:
                    self.candle_cache[key]=data
                    self._cache_used[key]=time.monotonic()
                self._tf_prefetch_retry[key]=time.monotonic()+120
            if self.busy or self._tf_prefetch_busy or self.overview_prefetch or not self.root.winfo_ismapped():return
            tab=self.tabs.index('current'); tf=self.tf.get(); generation=self.g
            frames=list(_CRYPTO_STEP); index=frames.index(tf)
            neighbors=[frames[i] for i in (index+1,index-1) if 0<=i<len(frames)]
            if tab==1:
                symbols=[self.overview_selected] if self.overview_chart and self.overview_chart.data else []
            else:
                symbols=[c.symbol for c in self.cards.get(tab,{}).values() if c.data]
            now=time.monotonic(); hist=max(1,min(1000,int(self.history.get())))
            self._tf_prefetch_retry={k:t for k,t in self._tf_prefetch_retry.items() if t>now}
            key=next(((sym,other) for other in neighbors for sym in symbols
                      if len(self.candle_cache.get((sym,other),[]))<hist
                      and (sym,other) not in self._tf_prefetch_retry),None)
            if key is None:return
            self._tf_prefetch_busy=True
            def task():
                data=[]
                try:
                    requested=1500 if key[1]=='1d' else hist
                    data=crypto_db_read(key,requested)
                    if len(data)<requested and generation==self.g and not self.busy:
                        fresh=load(*key,requested); crypto_db_write(key,fresh)
                        if key[1]=='1d' and fresh:self._daily_history_ready.add(key)
                        merged={k[0]:k for k in data}; merged.update({k[0]:k for k in fresh})
                        data=sorted(merged.values(),key=lambda k:k[0])[-requested:]
                except Exception:pass
                finally:self._tf_prefetch_results.put((key,data))
            try:self.prefetch_pool.submit(task)
            except RuntimeError:self._tf_prefetch_busy=False
        finally:
            self.root.after(2500,self.prefetch_timeframes)

    def prefetch_deep_history(self):
        # One low-priority batch, disk only; never modify live chart data.
        try:
            if self.busy or self._tf_prefetch_busy or self.overview_prefetch or not self.root.winfo_ismapped():return
            if getattr(self,'_deep_busy',False):return
            tab=self.tabs.index('current')
            cards=[self.overview_chart] if tab==1 else list(self.cards.get(tab,{}).values())
            if any(c and c.history_busy for c in cards):return
            now=time.monotonic()
            retry=getattr(self,'_deep_retry',{})
            self._deep_retry={k:v for k,v in retry.items() if v>now}
            candidates=[((c.symbol,c.tf),int(c.data[-1][0])) for c in cards if c and c.data and (c.symbol,c.tf) not in self._deep_retry]
            if not candidates:return
            idx=getattr(self,'_deep_cursor',0)%len(candidates)
            self._deep_cursor=idx+1
            key,latest=candidates[idx]; generation=self.g
            self._deep_busy=True
            self._deep_retry[key]=now+60
            def task():
                started=time.perf_counter()
                try:
                    target=2000 if key[1]=='1d' else MAX_HISTORY
                    step=_CRYPTO_STEP[key[1]]
                    cached=crypto_db_read(key,target,latest+1)
                    if not cached:return
                    oldest=int(cached[-1][0]); n=1
                    for k in reversed(cached[:-1]):
                        if int(k[0])!=oldest-step:break
                        oldest=int(k[0]); n+=1
                    if n>=target or generation!=self.g or self.busy:return
                    count=min(HISTORY_BATCH,target-n)
                    data=fetch('/fapi/v1/klines',dict(symbol=key[0],interval=key[1],limit=count,endTime=oldest-1))
                    crypto_db_write(key,data)
                    if len(data)<count:self._deep_retry_until=(key,time.monotonic()+3600)
                except Exception:pass
                finally:
                    crypto_perf('Deep history background',started,str(key))
                    self._deep_busy=False
            previous=getattr(self,'_deep_retry_until',None)
            if previous:
                self._deep_retry[previous[0]]=previous[1]; self._deep_retry_until=None
                if previous[0]==key:self._deep_busy=False; return
            try:self.prefetch_pool.submit(task)
            except RuntimeError:self._deep_busy=False
        finally:self.root.after(12000,self.prefetch_deep_history)

    def prefetch_overview(self, rows):
        # Warm a small rolling set of likely-to-be-selected symbols in the background.
        if self._tf_prefetch_busy or self.overview_prefetch:return
        tf=self.tf.get(); step={'1m':60000,'5m':300000,'15m':900000,'30m':1800000,'1h':3600000,'1d':86400000}[tf]
        for row in rows[:12]:
            key=(row[0],tf)
            if key in self.candle_cache or key in self.overview_prefetch:continue
            self.overview_prefetch.add(key)
            def task(key=key):
                try:
                    data=crypto_db_read(key,300)
                    if not data:
                        data=load(key[0],key[1],300); crypto_db_write(key,data)
                    self.root.after(0,lambda k=key,d=data:self._prefetch_done(k,d))
                except Exception:
                    self.root.after(0,lambda k=key:self.overview_prefetch.discard(k))
            self.prefetch_pool.submit(task)
            break

    def _prefetch_done(self,key,data):
        self.overview_prefetch.discard(key)
        if data and key not in self.candle_cache:self.candle_cache[key]=data
    def update_overview_table(self,rows):
        self.overview_rows=list(rows)
        self.prefetch_overview(self.overview_rows)
        col=self.overview_sort
        key_fn = (lambda r: float(r[1])) if col=='change' else (lambda r: float(r[2])) if col=='count' else (lambda r: float(r[4]))
        ordered=sorted(rows,key=key_fn,reverse=self.overview_sort_desc)
        existing=set(self.market_tree.get_children())
        wanted={r[0] for r in ordered}
        for item in existing-wanted:self.market_tree.delete(item)
        for r in ordered:
            sym,change,count,last,volume,_=r
            values=(sym,self.compact(volume),self.compact(count),f'{change:+.2f}%')
            if self.market_tree.exists(sym):self.market_tree.item(sym,values=values)
            else:self.market_tree.insert('', 'end', iid=sym, values=values)
            self.market_tree.tag_configure('up',foreground=UP); self.market_tree.tag_configure('down',foreground=DOWN)
            self.market_tree.item(sym,tags=('up' if change>=0 else 'down',))
        # Treeview does not reorder existing rows when values change: explicitly move them.
        for index, r in enumerate(ordered):
            self.market_tree.move(r[0], '', index)
        if self.overview_selected in wanted and self.market_tree.exists(self.overview_selected):self.market_tree.selection_set(self.overview_selected)
        elif ordered:
            self.overview_selected=ordered[0][0]; self.market_tree.selection_set(self.overview_selected)
    @staticmethod
    def compact(value):
        value=float(value)
        for unit,scale in [('B',1e9),('M',1e6),('K',1e3)]:
            if value>=scale:return f'{value/scale:.2f}{unit}'
        return f'{value:.0f}'
    def settings(self):
        w=tk.Toplevel(self.root); w.title('Настройки скринера'); w.configure(bg=BG); w.transient(self.root); w.resizable(False,False)
        frame=ttk.Frame(w,padding=18); frame.pack(fill='both',expand=True)
        rvol=tk.StringVar(value=self.rvol_min.get()); history=tk.StringVar(value=self.history.get())
        ttk.Label(frame,text='Начальная история свечей').grid(row=0,column=0,sticky='w',pady=8)
        ttk.Combobox(frame,textvariable=history,values=['100','300','500','1000'],state='readonly',width=12).grid(row=0,column=1,padx=10)
        ttk.Label(frame,text='Минимальный RVOL (5м)').grid(row=1,column=0,sticky='w',pady=8)
        ttk.Entry(frame,textvariable=rvol,width=14).grid(row=1,column=1,padx=10)
        def apply():
            try:
                if not math.isfinite(float(rvol.get())) or float(rvol.get())<=0:raise ValueError()
            except ValueError:
                messagebox.showerror('Настройки','Минимальный RVOL должен быть больше 0',parent=w); return
            self.tab_cache.clear(); self.minimum.set('0'); self.min_volume.set('0'); self.rvol_min.set(rvol.get()); self.history.set(history.get()); w.destroy(); self.reset()
        ttk.Button(frame,text='Применить',command=apply).grid(row=2,column=1,pady=10); w.bind('<Return>',lambda e:apply())
    def _trim_chart_caches(self):
        active={(c.symbol,c.tf) for group in self.cards.values() for c in group.values()}
        active.update((c.symbol,c.tf) for w,c in self.windows if w.winfo_exists())
        if self.overview_chart is not None and self.overview_chart.winfo_exists():
            active.add((self.overview_chart.symbol,self.overview_chart.tf))
        # Retain deep history for recently used charts within a candle budget.
        inactive=[k for k in self.candle_cache if k not in active]
        inactive.sort(key=lambda k:self._cache_used.get(k,0))
        total=sum(len(v) for v in self.candle_cache.values())
        for key in inactive:
            if total<=240000 and len(self.candle_cache)<=144:break
            total-=len(self.candle_cache.pop(key,[])); self._cache_used.pop(key,None)
        for cache,limit in ((self.tab_cache,12),(self.view_cache,128)):
            while len(cache)>limit:cache.pop(next(iter(cache)),None)

    def live_tick(self):
        tab=self.tabs.index('current')
        cards=list(self.cards.get(tab,{}).values())+[c for w,c in self.windows if w.winfo_exists()]
        if tab==1 and self.overview_chart is not None and self.overview_chart.winfo_exists():
            cards.append(self.overview_chart)
        self.feed.subscribe({(c.symbol,c.tf) for c in cards})
        updates,state=self.feed.drain()
        if state!=getattr(self,'_last_live_state',None):
            self._last_live_state=state; self.live_status.set('● '+state); self.live_label.configure(fg=UP if state=='LIVE' else '#91a5bd')
        for c in cards:
            if (c.symbol,c.tf) in updates:c.live(updates[(c.symbol,c.tf)])
            if c.data:
                key=(c.symbol,c.tf); self.candle_cache[key]=c.data; self._cache_used[key]=time.monotonic()
        if time.monotonic()-getattr(self,'_last_cache_trim',0)>10:
            self._last_cache_trim=time.monotonic(); self._trim_chart_caches()
        self.root.after(200,self.live_tick)
    def tooltip(self,widget,hint):
        def enter(e):
            leave(e); tip=tk.Toplevel(widget); tip.wm_overrideredirect(True); tip.wm_geometry(f'+{widget.winfo_rootx()}+{widget.winfo_rooty()+widget.winfo_height()+3}'); tk.Label(tip,text=hint,bg=PANEL,fg=FG,padx=6,pady=4).pack(); widget.tip=tip
        def leave(e):
            if getattr(widget,'tip',None):widget.tip.destroy(); widget.tip=None
        widget.bind('<Enter>',enter,add='+'); widget.bind('<Leave>',leave,add='+')
    def hover(self,widget,paint):
        def change(value):
            widget.hover=value; paint()
        widget.bind('<Enter>',lambda e:change(True),add='+')
        widget.bind('<Leave>',lambda e:change(False),add='+')
    def toolbar(self,parent,vertical=False):
        for kind,var,hint in [('ray',self.ray_mode,'Горизонтальный луч (удаление: средняя кнопка мыши)'),('magnet',self.magnet,'Магнит: 0 — выкл., 1 — средний, 2 — сильный. Нажми для переключения')]:
            c=tk.Canvas(parent,width=36,height=32,bg=BG,highlightthickness=0,cursor='hand2'); c.pack(side='top' if vertical else 'left',padx=2,pady=3 if vertical else 0)
            def paint(*_,c=c,var=var,kind=kind):
                if not c.winfo_exists():return
                c.delete('all'); color='#8cbcff' if var.get() else '#b2b5be'
                bg='#344456' if getattr(c,'hover',False) else '#1b2837' if var.get() else BG
                c.create_rectangle(1,1,35,31,fill=bg,outline='')
                if kind=='ray':
                    c.create_line(8,13,25,13,fill=color,width=1)
                    c.create_oval(4,11,8,15,fill=bg,outline=color,width=1)
                else:
                    c.create_arc(6,7,24,23,start=180,extent=180,style='arc',outline=color,width=1.5)
                    c.create_arc(11,7,19,17,start=180,extent=180,style='arc',outline=color,width=1.5)
                    for x in (6,11,19,24):c.create_line(x,5,x,15,fill=color,width=1.5)
                    for x in (6,19):
                        c.create_line(x,5,x+5,5,fill=color,width=1.5)
                        c.create_line(x,9,x+5,9,fill=color,width=1)
                if var.get():c.create_line(5,24,25,24,fill=color,width=1)
                c.scale('all',0,0,1.18,1.18)
                if kind=='magnet':c.create_text(31,9,text=str(var.get()),fill=color,font=('Segoe UI',8,'bold'))
            token=var.trace_add('write',paint); c.bind('<Destroy>',lambda e,var=var,token=token:var.trace_remove('write',token)); c.bind('<Button-1>',lambda e,var=var,kind=kind:var.set((var.get()+1)%3 if kind=='magnet' else not var.get())); paint()
            self.hover(c,paint); self.tooltip(c,hint)

    def select_chart(self,chart):
        old=self.active_chart
        if old is not None and old.winfo_exists():old.configure(highlightbackground="#344456",highlightcolor="#344456")
        self.active_chart=chart
        chart.configure(highlightbackground="#3478f6",highlightcolor="#3478f6")
    def save_rays(self):
        try:
            self.ray_file.parent.mkdir(parents=True,exist_ok=True)
            tmp=self.ray_file.with_suffix('.tmp'); tmp.write_text(json.dumps(self.rays,ensure_ascii=False),encoding='utf-8'); tmp.replace(self.ray_file)
        except OSError as e:messagebox.showwarning('Лучи',f'Не удалось сохранить: {e}')
    def redraw(self):
        for cards in self.cards.values():
            for c in cards.values():c.draw()
        for w,c in self.windows:
            if w.winfo_exists():c.draw()
    def reset(self):
        self.page=0; self.g+=1; self.preview(); self.refresh()
    def preview(self):
        tab=self.tabs.index('current'); tf=self.tf.get(); num=int(self.number.get())
        cached=self.tab_cache.get((tab,tf,num,self.page))
        if cached:
            charts,pages=cached; self.pages=pages; self.page_label.set(f'Страница {self.page+1} из {pages}')
            self.render(tab,tf,num,[(r,self.candle_cache.get((r[0],tf),d),e) for r,d,e in charts])
        elif tab!=1 and self.cards.get(tab):
            rows=[c.row for c in self.cards[tab].values() if c.row]
            if rows:
                self.render(tab,tf,num,[(r,self.candle_cache.get((r[0],tf)),None) for r in rows])
                g=self.g
                def disk_preview():
                    for r in rows:
                        if g!=self.g:return
                        key=(r[0],tf)
                        data=crypto_db_read(key,500)
                        if data:self.root.after(0,lambda k=key,d=data:self._grid_disk_preview(g,tab,k,d))
                threading.Thread(target=disk_preview,daemon=True).start()
        elif tab==1 and self.overview_chart and self.overview_chart.row:
            r=self.overview_chart.row
            self.render_overview_chart(tf,[(r,self.candle_cache.get((r[0],tf)),None)])
    def _grid_disk_preview(self,g,tab,key,data):
        if g!=self.g:return
        c=self.cards.get(tab,{}).get(key)
        if c and c.winfo_exists() and not c.data and c.row:
            c.update_data(c.row,data,None); self.candle_cache[key]=data
    def analytics(self,active,rv):
        try:
            def scan(r):
                try:
                    d=load(r[0],'5m',52); now=int(time.time()*1000); score=relative_volume(d,now); marks={}
                    for i in range(50,len(d)):
                        k=d[i]; avg=sum(float(b[7]) for b in d[i-50:i])/50; fraction=min(1,(now-int(k[0]))/300000)
                        if avg>0 and fraction>=1/3 and float(k[7])/avg/fraction>=2:marks[int(k[0])]=float(k[7])/avg/fraction
                    return r[0],score,marks
                except Exception:return r[0],None,{}
            results=list(self.analytics_pool.map(scan,sorted(active,key=lambda r:-abs(r[1]))[:24])); now=time.time(); events={}
            for sym,score,marks in results:
                events[sym]=[(t,x) for t,x in self.volume_events.get(sym,[]) if now-t<900 and x>=rv]
                if score is not None and score>=rv:events[sym].append((now,score))
            with self.analytics_lock:
                self.volume_events=events; self.volume_marks={sym:marks for sym,score,marks in results}; self.rvol_scores={sym:score for sym,score,marks in results}
        finally:self.analytics_busy=False

    def move(self,d):
        if 0<=self.page+d<self.pages:self.page+=d; self.g+=1; self.preview(); self.refresh()
    def tick(self):self.refresh(); self.root.after(10000,self.tick)
    def refresh(self):
        if getattr(self, '_closing', False) or self.busy:return
        try:m=int(self.minimum.get().replace(' ','')); v=int(self.min_volume.get()); rv=float(self.rvol_min.get()); assert m>=0 and v>=0 and rv>0
        except (ValueError,AssertionError):self.status.set('Введите целое число сделок от 0');return
        self.busy=True; args=(self.g,self.tabs.index('current'),self.page,self.tf.get(),int(self.number.get()),int(self.history.get()),m,v,rv,[(c.symbol,c.tf) for win,c in self.windows if win.winfo_exists()],self.crypto_market_sort); threading.Thread(target=self.worker,args=args,daemon=True).start()
    def worker(self,g,tab,page,tf,num,hist,m,v,rv,windows,market_sort):
        try:
            if self.symbols is None:self.symbols={s['symbol'] for s in fetch('/fapi/v1/exchangeInfo')['symbols'] if s['contractType']=='PERPETUAL' and s['quoteAsset']=='USDT' and s['status']=='TRADING'}
            rows=getattr(self,'_crypto_rank_rows',None)
            if not rows or time.monotonic()-getattr(self,'_crypto_rank_at',0)>=30:
                try:
                    rows=[(x['symbol'],float(x['priceChangePercent']),int(x['count']),x['lastPrice'],float(x['quoteVolume']),None) for x in fetch('/fapi/v1/ticker/24hr') if x['symbol'] in self.symbols]
                    self._crypto_rank_rows=rows; self._crypto_rank_at=time.monotonic()
                except Exception:
                    if not rows:raise
            active=rows; failures=0
            if not self.analytics_busy and time.monotonic()-getattr(self,"_analytics_started",-1e9)>=60:
                self._analytics_started=time.monotonic(); self.analytics_busy=True; threading.Thread(target=self.analytics,args=(active,rv),daemon=True).start()
            with self.analytics_lock:
                scores=dict(self.rvol_scores); events=dict(self.volume_events)
            if tab==1:
                sort=self.overview_sort
                key_fn=(lambda r:float(r[1])) if sort=='change' else (lambda r:float(r[2])) if sort=='count' else (lambda r:float(r[4]))
                group=sorted(active,key=key_fn,reverse=self.overview_sort_desc)
                chosen=next((r for r in active if r[0]==self.overview_selected),None)
                if chosen is None and group: chosen=group[0]
                selected=[chosen] if chosen else []
            else:group=self._rank_crypto_market(active,market_sort)
            pages=max(1,math.ceil(len(group)/num)); page=min(page,pages-1)
            if tab!=1:selected=group[page*num:page*num+num]
            bysym={r[0]:r for r in rows}; bysym.update({r[0]:r for r in group}); keys=list(dict.fromkeys([(r[0],tf) for r in selected]+windows))
            def get(key):
                if g!=self.g:return key,(None,'cancelled')
                self._cache_used[key]=time.monotonic()
                requested=1500 if key[1]=='1d' else hist
                cached=self.candle_cache.get(key,[]) or crypto_db_read(key,requested)
                if key[1]=='1d' and len(cached)<requested:
                    disk=crypto_db_read(key,requested)
                    merged={k[0]:k for k in disk}; merged.update({k[0]:k for k in cached})
                    cached=sorted(merged.values(),key=lambda k:k[0])
                if cached and g==self.g:
                    self.preview_q.put((g,tab,tf,num,key,cached))
                try:
                    step=_CRYPTO_STEP[key[1]]
                    now=int(time.time()*1000)
                    contiguous=bool(cached) and all(int(y[0])-int(x[0])==step for x,y in zip(cached,cached[1:]))
                    daily_ready=getattr(self,'_daily_history_ready',None)
                    if daily_ready is None:
                        daily_ready=self._daily_history_ready=set()
                    if contiguous and (len(cached)>=requested or (key[1]=='1d' and key in daily_ready)):
                        count=max(2,min(requested,(now-int(cached[-1][0]))//step+2))
                        if now-int(cached[-1][0])>=requested*step:cached=[]
                    else:count=requested
                    fresh=load(*key,count); crypto_db_write(key,fresh)
                    if key[1]=='1d' and count==requested and fresh:daily_ready.add(key)
                    merged={k[0]:k for k in cached}; merged.update({k[0]:k for k in fresh})
                    data=sorted(merged.values(),key=lambda k:k[0])[-MAX_HISTORY:]
                    return key,(data,None)
                except Exception as e:return key,(cached or None,None if cached else str(e))
            selected_keys=[(r[0],tf) for r in selected]
            self.preview_q.put((g,tab,tf,num,None,selected))
            futures=[self.chart_pool.submit(get,key) for key in keys]
            data={}
            for future in as_completed(futures):
                key,result=future.result(); data[key]=result
                if result[0] and key in selected_keys:self.preview_q.put((g,tab,tf,num,key,result[0]))
            charts=[(r,*data[(r[0],tf)]) for r in selected]; extras={k:(bysym[k[0]],*data[k]) for k in windows if k[0] in bysym}
            if tab==1: extras['__market_rows__']=rows
            self.q.put((g,tab,page,pages,tf,num,len(active),len(rows),charts,extras,failures,scores,None))
        except Exception as e:self.q.put((g,tab,page,1,tf,num,0,0,[],{},0,{},str(e)))
    def poll(self):
        dirty=False
        for _ in range(100):
            try:g,tab,tf,num,key,data=self.preview_q.get_nowait()
            except queue.Empty:break
            if g!=self.g:continue
            if key is None:
                self._progress_rows=data; self._progress_data={}; self._progress_context=(g,tab,tf,num)
            elif getattr(self,'_progress_context',None)==(g,tab,tf,num):
                self._progress_data[key]=data; dirty=True
        if dirty and getattr(self,"_progress_context",(None,))[0]==self.g:
            g,tab,tf,num=self._progress_context
            charts=[(r,self._progress_data.get((r[0],tf)) or self.candle_cache.get((r[0],tf)),None) for r in self._progress_rows]
            if tab==1:
                if charts and charts[0][1]:self.render_overview_chart(tf,charts)
            else:self.render(tab,tf,num,charts)
        for _ in range(20):
            try:c,key,oldest,count,data,error,done=self.history_q.get_nowait()
            except queue.Empty:break
            if c.winfo_exists() and (c.symbol,c.tf)==key:
                c.history_result(oldest,count,data,error,done)
                if c.data:self.candle_cache[(c.symbol,c.tf)]=c.data
        try:
            g,tab,page,pages,tf,num,active,total,charts,extras,failures,scores,error=self.q.get_nowait(); self.busy=False
            if g!=self.g:self.refresh()
            elif error:self.status.set('Ошибка API: '+error+' | Предыдущие данные сохранены')
            else:
                self.tab_cache[(tab,tf,num,page)]=(charts,pages); self.page=page; self.pages=pages; self.page_label.set(f'Страница {page+1} из {pages}'); self.status.set(f'Активных: {active} из {total} | {datetime.now():%H:%M:%S} | 10 сек. | {tf}'+(f' | Ошибки расчёта: {failures}' if failures else '')); self.render(tab,tf,num,charts)
                if tab==1:
                    self.update_overview_table(extras.get('__market_rows__',[]))
                    self.render_overview_chart(tf,charts)
                self.windows=[(w,c) for w,c in self.windows if w.winfo_exists()]
                for w,c in self.windows:
                    if (c.symbol,c.tf) in extras:c.update_data(*extras[(c.symbol,c.tf)])
        except queue.Empty:pass
        self.root.after(100,self.poll)
    def render(self,tab,tf,num,charts):
        if tab==1:return
        f=self.frames[tab]; cols=2 if num<=6 else 3 if num==9 else 4; nr=math.ceil(num/cols); old=self.cards.get(tab,{}); new={}; keys={(r[0],tf) for r,d,e in charts}
        for k,c in old.items():
            if k not in keys:
                self.view_cache[k]=(c.n,c.offset,c.y_range)
        spare={k[0]:c for k,c in old.items() if k not in keys and k[0] in {r[0] for r,d,e in charts}}
        for k,c in old.items():
            if k not in keys and spare.get(k[0]) is not c:c.destroy()
        for i in range(4):f.columnconfigure(i,weight=int(i<cols),uniform='c' if i<cols else ''); f.rowconfigure(i,weight=int(i<nr),uniform='r' if i<nr else '')
        for i,(r,d,e) in enumerate(charts):
            k=(r[0],tf); c=old.get(k) or spare.pop(r[0],None)
            if c is None:c=Chart(f,self,*k)
            elif (c.symbol,c.tf)!=k:
                c.symbol,c.tf=k; c.data=[]; c.row=None; c.error=None; c.n=None; c.offset=0; c.y_range=None
                c.history_busy=False; c.history_done=False; c.history_retry=0; c._last_draw_at=0
            if k not in old and k in self.view_cache:c.n,c.offset,c.y_range=self.view_cache[k]
            c.grid(row=i//cols,column=i%cols,sticky='nsew',padx=0,pady=0); c.update_data(r,d,e); new[k]=c
            if c.data:self.candle_cache[k]=c.data
        self.cards[tab]=new
    def render_overview_chart(self,tf,charts):
        if not charts:return
        r,d,e=charts[0]; key=(r[0],tf)
        if self.overview_chart is None or not self.overview_chart.winfo_exists():
            self.overview_chart=Chart(self.overview_chart_host,self,*key,large=True)
            self.overview_chart.pack(fill='both',expand=True)
        else:
            # Reuse the same canvas; clear prior symbol candles to avoid mixing markets.
            changed=self.overview_chart.symbol!=r[0] or self.overview_chart.tf!=tf
            self.overview_chart.symbol=r[0]; self.overview_chart.tf=tf
            if changed:
                self.overview_chart.data=[]; self.overview_chart.row=None
                self.overview_chart.error=None; self.overview_chart.n=None
                self.overview_chart.offset=0; self.overview_chart.y_range=None
            if changed:
                self.overview_chart.history_busy=False; self.overview_chart.history_done=False
                self.overview_chart.history_retry=0
        self.overview_chart.update_data(r,d,e)
        if d:self.candle_cache[key]=d
    def open_chart(self,src):
        w=tk.Toplevel(self.root); w.title(src.symbol+' | '+src.tf); w.geometry('1050x650'); tools=ttk.Frame(w,padding=2); tools.pack(fill='x'); c=Chart(w,self,src.symbol,src.tf,True); c.pack(fill='both',expand=True); c.n=src.n; c.offset=src.offset; c.y_range=src.y_range; c.update_data(src.row,src.data,src.error); self.windows.append((w,c))

TV_HTML = '<!doctype html><html><head><meta charset="utf-8"><style>\n:root{color-scheme:dark;--bg:#0b1017;--panel:#111923;--line:#263342;--text:#eef3fa;--muted:#8795a7;--blue:#579cff;--green:#00c9a7;--red:#f05260}\n*{box-sizing:border-box}html,body,#chart{margin:0;width:100%;height:100%;overflow:hidden;background:var(--bg);color:var(--text);font:13px "Segoe UI",Arial,sans-serif}\n#chart{position:relative}\n#chart.magnet-snapped,#chart.magnet-snapped *{cursor:none!important}\n#msg{position:absolute;top:8px;left:54px;z-index:5;font:12px "Segoe UI";pointer-events:none;color:#d9e3ef;text-shadow:0 1px 3px #000}\n#toggleTools{position:absolute;top:8px;left:8px;z-index:18;width:34px;height:34px;display:grid;place-items:center;background:#121d29;color:#dbe7f5;border:1px solid #2b3a4b;border-radius:8px;cursor:pointer;box-shadow:0 3px 12px #0005}\n#toggleTools svg{width:19px;height:19px}\n#tools{position:absolute;z-index:16;left:8px;top:48px;bottom:10px;width:44px;display:flex;flex-direction:column;align-items:center;gap:4px;padding:5px 4px;background:rgba(13,20,29,.96);border:1px solid #293849;border-radius:10px;box-shadow:0 8px 26px #0007;backdrop-filter:blur(8px);overflow:visible}\n#tools[hidden]{display:none}\n.tool-scroll{width:100%;display:flex;flex-direction:column;align-items:center;gap:4px;overflow-y:auto;overflow-x:visible;scrollbar-width:thin;scrollbar-color:#405166 transparent}\n.tool-icon{width:34px;height:34px;min-width:34px;display:grid;place-items:center;padding:0;background:transparent;color:#aab8c8;border:1px solid transparent;border-radius:7px;cursor:pointer;transition:background .12s,border-color .12s,color .12s}\n.tool-icon svg{width:19px;height:19px;fill:none;stroke:currentColor;stroke-width:1.65;stroke-linecap:round;stroke-linejoin:round}\n.tool-icon:hover{background:#1b2a3b;color:#f2f7ff;border-color:#34485f}\n.tool-icon.active,.tool-icon[aria-pressed="true"]{background:#24466f;color:#a9d0ff;border-color:#4779b2;box-shadow:inset 0 0 0 1px #4779b255}\n.tool-sep{width:26px;height:1px;flex:0 0 1px;background:#304154;margin:3px 0}\n.tool-group{position:relative;width:34px;flex:0 0 auto}\n.tool-flyout{position:fixed;left:58px;top:50px;z-index:25;min-width:218px;max-height:min(72vh,620px);overflow:auto;padding:6px;background:rgba(19,29,41,.98);border:1px solid #34485e;border-radius:9px;box-shadow:0 12px 30px #0009;display:flex;flex-direction:column;gap:3px;backdrop-filter:blur(10px)}\n.tool-flyout[hidden]{display:none}\n.tool-flyout button{width:100%;height:34px;display:flex;align-items:center;gap:10px;padding:0 9px;background:transparent;color:#d9e3ef;border:1px solid transparent;border-radius:6px;text-align:left;font:12px "Segoe UI";cursor:pointer}\n.tool-flyout button svg{width:18px;height:18px;flex:0 0 18px;fill:none;stroke:currentColor;stroke-width:1.65;stroke-linecap:round;stroke-linejoin:round}\n.tool-flyout button:hover{background:#21354b;border-color:#36516e}\n.tool-flyout button.active{background:#24466f;color:#b8d7ff;border-color:#4779b2}\n.tool-flyout .flyout-caption{padding:5px 9px 3px;color:#7f91a5;font-size:10px;text-transform:uppercase;letter-spacing:.08em}\n#tools-bottom{margin-top:auto;display:flex;flex-direction:column;align-items:center;gap:4px;width:100%}\n#saveStatus{max-width:34px;overflow:hidden;font:9px "Segoe UI";color:var(--green);text-align:center;white-space:nowrap}\n#chartSettings,#objectTree,#objectStyle{position:absolute;z-index:30;top:50px;left:58px;background:rgba(20,31,44,.98);color:#eaf1f9;border:1px solid #35495f;border-radius:9px;padding:12px;font:13px "Segoe UI";max-height:calc(100% - 70px);overflow:auto;box-shadow:0 12px 30px #0008;min-width:240px;backdrop-filter:blur(10px)}\n#chartSettings[hidden],#objectTree[hidden],#objectStyle[hidden]{display:none}\n#chartSettings label,#objectStyle label{display:flex;align-items:center;justify-content:space-between;gap:14px;margin:9px 0;color:#b9c6d5}\n#chartSettings button,#objectTree button,#objectStyle button{background:#26384b;color:#edf4fc;border:1px solid #40556c;border-radius:6px;padding:6px 9px;cursor:pointer}\n#objectTree{min-width:280px;width:320px}#objectTreeHeader{display:flex;align-items:center;justify-content:space-between;margin-bottom:8px;font-weight:600}\n.object-row{display:flex;align-items:center;gap:5px;padding:4px 0;border-bottom:1px solid #263747}\n.object-row .object-name{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;text-align:left;background:transparent;border:0;padding:5px;color:#dce7f3}\n.object-row .object-name.selected{color:#9bc8ff;background:#1e3550}\n.object-row button.small{padding:4px 6px;font-size:11px}\n#objectStyle{min-width:265px}#objectStyle input[type=color]{width:44px;height:27px;border:0;background:transparent;padding:0}#objectStyle input[type=range]{width:110px}\n#objectStyle select,#objectStyle input[type=text]{background:#0d1722;color:#edf4fc;border:1px solid #3b5068;border-radius:5px;padding:6px;max-width:145px}\n.dialog-actions{display:flex;justify-content:flex-end;gap:7px;margin-top:12px}\n#tools button:focus-visible,#toggleTools:focus-visible{outline:2px solid #73b5ff;outline-offset:2px}\n\n#mag{position:relative}#mag svg{width:19px;height:19px;margin-left:-3px}#magBadge{position:absolute;right:2px;top:1px;font:bold 9px "Segoe UI";line-height:11px;color:inherit}#mag .mag-caret{position:absolute;right:3px;bottom:4px;width:0;height:0;border-left:3px solid transparent;border-right:3px solid transparent;border-top:3px solid currentColor}#mag[data-magnet-mode="2"]{background:#285582;border-color:#76b9ff;color:#e3f2ff}#mag[data-magnet-mode="0"] .mag-off{stroke:#8999ab;stroke-width:1.9}\n#menu-magnet{min-width:0;width:228px;max-width:calc(100vw - 16px);max-height:calc(100vh - 16px)}#menu-magnet .mag-choice{height:44px;min-height:44px;gap:8px}#menu-magnet .mag-label{flex:1;min-width:0}#menu-magnet small{display:block;color:#9badc1;font-size:10px;margin-top:3px}#menu-magnet .mag-check{visibility:hidden;color:#a9d0ff;font-size:15px}#menu-magnet .mag-choice.active .mag-check{visibility:visible}#menu-magnet button:disabled{opacity:.55;cursor:wait}#magStatus:empty{display:none}#magStatus{font-size:11px;padding:4px 8px;color:#f5af83}\n</style><script src="https://unpkg.com/lightweight-charts@5.0.8/dist/lightweight-charts.standalone.production.js" onerror="this.onerror=null;this.src=\'https://unpkg.com/lightweight-charts@4.2.3/dist/lightweight-charts.standalone.production.js\';"></script></head><body><div id="chart"></div><div id="msg"></div><button id="toggleTools" title="Показать инструменты рисования"><svg viewBox="0 0 24 24"><path d="M4 20l4.2-1 10.9-10.9a2.1 2.1 0 0 0-3-3L5.2 16z"/><path d="M14.8 6.2l3 3"/><path d="M4 20h5"/></svg></button>\n<div id="tools" hidden>\n <div class="tool-scroll">\n  <button id="select" class="tool-icon" data-tool="select" title="Курсор / выбор" aria-label="Курсор / выбор"><svg viewBox="0 0 24 24"><path d="M5 3l13 12-6 .7-2.7 5.3z"/><path d="M12 16l3 5"/></svg></button>\n  <div class="tool-sep"></div>\n  <div class="tool-group"><button class="tool-icon" data-menu="lines" title="Линии и каналы" aria-label="Линии и каналы" aria-expanded="false"><svg viewBox="0 0 24 24"><path d="M4 19L19 4"/><path d="M5 5h4M5 5v4M19 19h-4m4 0v-4"/></svg></button><div class="tool-flyout" id="menu-lines" hidden><div class="flyout-caption">Линии и каналы</div><button id="trend" data-tool="trend" title="Трендовая линия"><svg viewBox="0 0 24 24"><path d="M4 19L19 5"/><circle cx="4" cy="19" r="1.5"/><circle cx="19" cy="5" r="1.5"/></svg><span>Трендовая линия</span></button><button id="ray" data-tool="ray" title="Горизонтальный луч"><svg viewBox="0 0 24 24"><path d="M4 12h16M16 8l4 4-4 4"/></svg><span>Горизонтальный луч</span></button><button id="trendRay" data-tool="trendRay" title="Наклонный луч"><svg viewBox="0 0 24 24"><path d="M4 18L20 5M15 5h5v5"/></svg><span>Наклонный луч</span></button><button id="extended" data-tool="extended" title="Продлённая линия"><svg viewBox="0 0 24 24"><path d="M3 17L21 7M3 17l4-1m-4 1 1-4M21 7l-4 1m4-1-1 4"/></svg><span>Продлённая линия</span></button><button id="hline" data-tool="hline" title="Горизонтальная линия"><svg viewBox="0 0 24 24"><path d="M3 12h18"/></svg><span>Горизонтальная линия</span></button><button id="vline" data-tool="vline" title="Вертикальная линия"><svg viewBox="0 0 24 24"><path d="M12 3v18"/></svg><span>Вертикальная линия</span></button><button id="channel" data-tool="channel" title="Параллельный канал"><svg viewBox="0 0 24 24"><path d="M4 18L18 5M7 21L21 8M4 18h4M18 5h4"/></svg><span>Параллельный канал</span></button><button id="pitchfork" data-tool="pitchfork" title="Вилы Эндрюса"><svg viewBox="0 0 24 24"><path d="M4 19L20 5M4 19L20 13M4 19L20 21M4 19v-4M20 5v4M20 13v4M20 21v-4"/></svg><span>Вилы Эндрюса</span></button></div></div>\n  <div class="tool-group"><button class="tool-icon" data-menu="fib" title="Инструменты Фибоначчи" aria-label="Инструменты Фибоначчи" aria-expanded="false"><svg viewBox="0 0 24 24"><path d="M4 5h16M4 9h12M4 13h16M4 17h12M4 21h16"/><path d="M7 3v20"/></svg></button><div class="tool-flyout" id="menu-fib" hidden><div class="flyout-caption">Инструменты Фибоначчи</div><button id="fib" data-tool="fib" title="Коррекция Фибоначчи"><svg viewBox="0 0 24 24"><path d="M4 5h16M4 9h13M4 13h16M4 17h13M4 21h16"/><path d="M7 3v20"/></svg><span>Коррекция Фибоначчи</span></button><button id="fibExt" data-tool="fibExt" title="Расширение Фибоначчи"><svg viewBox="0 0 24 24"><path d="M3 17L9 6l5 6 7-8M3 17h18M9 6v14M14 12v8"/></svg><span>Расширение Фибоначчи</span></button></div></div>\n  <div class="tool-group"><button class="tool-icon" data-menu="shapes" title="Фигуры и аннотации" aria-label="Фигуры и аннотации" aria-expanded="false"><svg viewBox="0 0 24 24"><rect x="3" y="4" width="10" height="9" rx="1"/><circle cx="17.5" cy="16.5" r="4"/><path d="M13 20l3-3"/></svg></button><div class="tool-flyout" id="menu-shapes" hidden><div class="flyout-caption">Фигуры и аннотации</div><button id="rectangle" data-tool="rectangle" title="Прямоугольник"><svg viewBox="0 0 24 24"><rect x="4" y="5" width="16" height="14" rx="1"/></svg><span>Прямоугольник</span></button><button id="ellipse" data-tool="ellipse" title="Эллипс"><svg viewBox="0 0 24 24"><ellipse cx="12" cy="12" rx="8" ry="6"/></svg><span>Эллипс</span></button><button id="brush" data-tool="brush" title="Кисть"><svg viewBox="0 0 24 24"><path d="M5 18c3-8 5 4 8-4s4 1 6-8"/><path d="M4 20c2-2 4-2 6-1"/></svg><span>Кисть / свободное рисование</span></button><button id="arrow" data-tool="arrow" title="Стрелка"><svg viewBox="0 0 24 24"><path d="M4 19L19 4M10 4h9v9"/></svg><span>Стрелка</span></button><button id="triangle" data-tool="triangle" title="Треугольник"><svg viewBox="0 0 24 24"><path d="M12 4L21 20H3z"/></svg><span>Треугольник</span></button><button id="path" data-tool="path" title="Ломаная линия"><svg viewBox="0 0 24 24"><path d="M4 18L9 7l5 8 6-10"/><circle cx="4" cy="18" r="1.5"/><circle cx="9" cy="7" r="1.5"/><circle cx="14" cy="15" r="1.5"/><circle cx="20" cy="5" r="1.5"/></svg><span>Ломаная линия</span></button><button id="text" data-tool="text" title="Текст"><svg viewBox="0 0 24 24"><path d="M4 6h16M12 6v13M8 19h8"/></svg><span>Текстовая заметка</span></button></div></div>\n  <div class="tool-group"><button class="tool-icon" data-menu="position" title="Long / Short Position" aria-label="Long / Short Position" aria-expanded="false"><svg viewBox="0 0 24 24"><path d="M4 5h16v14H4z"/><path d="M4 10h16"/><path d="M12 5v14"/><path d="M8 7l2 2-2 2M16 17l-2-2 2-2"/></svg></button><div class="tool-flyout" id="menu-position" hidden><div class="flyout-caption">Long / Short Position</div><button id="long" data-tool="long" title="Long Position"><svg viewBox="0 0 24 24"><path d="M4 18h16M4 12h16M4 6h16"/><path d="M12 19V5m-4 4 4-4 4 4"/></svg><span>Long Position</span></button><button id="short" data-tool="short" title="Short Position"><svg viewBox="0 0 24 24"><path d="M4 18h16M4 12h16M4 6h16"/><path d="M12 5v14m-4-4 4 4 4-4"/></svg><span>Short Position</span></button></div></div>\n  <div class="tool-group"><button class="tool-icon" data-menu="measure" title="Измерение" aria-label="Измерение" aria-expanded="false"><svg viewBox="0 0 24 24"><path d="M4 18L18 4l3 3L7 21z"/><path d="M13 9l2 2M10 12l2 2M7 15l2 2"/></svg></button><div class="tool-flyout" id="menu-measure" hidden><div class="flyout-caption">Измерение</div><button id="measure" data-tool="measure" title="Линейка / Price Range"><svg viewBox="0 0 24 24"><path d="M4 18L18 4l3 3L7 21z"/><path d="M13 9l2 2M10 12l2 2M7 15l2 2"/></svg><span>Линейка / Price Range</span></button></div></div>\n  <div class="tool-sep"></div>\n  <div class="tool-group"><button id="mag" class="tool-icon" data-menu="magnet" data-magnet-mode="0" title="Магнит: выключен" aria-label="Магнит: выключен" aria-haspopup="true" aria-expanded="false"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 4v9a7 7 0 0 0 14 0V4h-5v9a2 2 0 0 1-4 0V4z"/><path d="M5 8h5m4 0h5"/><path d="M3 21L21 3" class="mag-off"/></svg><span id="magBadge" aria-hidden="true">×</span><span class="mag-caret" aria-hidden="true"></span></button><div class="tool-flyout" id="menu-magnet" hidden><div class="flyout-caption">Привязка к свечам</div><button class="mag-choice" data-magnet="0" aria-pressed="true"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 4v9a7 7 0 0 0 14 0V4h-5v9a2 2 0 0 1-4 0V4z"/><path d="M5 8h5m4 0h5"/><path d="M3 21L21 3" class="mag-off"/></svg><span class="mag-label">Выключен<small>Свободная цена</small></span><span class="mag-check" aria-hidden="true">✓</span></button><button class="mag-choice" data-magnet="1" aria-pressed="false"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 4v9a7 7 0 0 0 14 0V4h-5v9a2 2 0 0 1-4 0V4z"/><path d="M5 8h5m4 0h5"/><path d="M7 1v1m10-1v1"/></svg><span class="mag-label">Слабый магнит<small>До 80 px от OHLC</small></span><span class="mag-check" aria-hidden="true">✓</span></button><button class="mag-choice" data-magnet="2" aria-pressed="false"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 4v9a7 7 0 0 0 14 0V4h-5v9a2 2 0 0 1-4 0V4z"/><path d="M5 8h5m4 0h5"/><path d="M2 1l2 2m4-2v1m8-1v1m4-1l-2 2"/></svg><span class="mag-label">Сильный магнит<small>До 200 px от OHLC</small></span><span class="mag-check" aria-hidden="true">✓</span></button><div id="magStatus" role="status" aria-live="polite"></div></div></div>\n  <button id="stay" class="tool-icon" data-tool="stay" title="Оставаться в режиме рисования" aria-label="Оставаться в режиме рисования"><svg viewBox="0 0 24 24"><path d="M5 5h14v14H5z"/><path d="M8 12l2.5 2.5L16 9"/></svg></button>\n  <button id="lock" class="tool-icon" data-tool="lock" title="Заблокировать рисунки" aria-label="Заблокировать рисунки"><svg viewBox="0 0 24 24"><rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3M12 14v3"/></svg></button>\n  <button id="hide" class="tool-icon" data-tool="hide" title="Скрыть рисунки" aria-label="Скрыть рисунки"><svg viewBox="0 0 24 24"><path d="M2.5 12s3.4-6 9.5-6 9.5 6 9.5 6-3.4 6-9.5 6-9.5-6-9.5-6z"/><circle cx="12" cy="12" r="2.5"/></svg></button>\n  <button id="objects" class="tool-icon" data-tool="objects" title="Дерево объектов" aria-label="Дерево объектов"><svg viewBox="0 0 24 24"><rect x="4" y="4" width="16" height="4" rx="1"/><rect x="4" y="10" width="16" height="4" rx="1"/><rect x="4" y="16" width="16" height="4" rx="1"/></svg></button>\n  <div class="tool-sep"></div>\n  <button id="undo" class="tool-icon" data-tool="undo" title="Отменить" aria-label="Отменить"><svg viewBox="0 0 24 24"><path d="M9 8L4 12l5 4"/><path d="M5 12h8a6 6 0 0 1 6 6"/></svg></button>\n  <button id="redo" class="tool-icon" data-tool="redo" title="Повторить" aria-label="Повторить"><svg viewBox="0 0 24 24"><path d="M15 8l5 4-5 4"/><path d="M19 12h-8a6 6 0 0 0-6 6"/></svg></button>\n  <button id="style" class="tool-icon" data-tool="style" title="Свойства выбранного объекта" aria-label="Свойства выбранного объекта"><svg viewBox="0 0 24 24"><path d="M12 3l2.2 2.1 3-.1.8 2.9 2.4 1.8-1 2.8 1 2.8-2.4 1.8-.8 2.9-3-.1L12 21l-2.2-2.1-3 .1-.8-2.9-2.4-1.8 1-2.8-1-2.8L6 6.9l.8-2.9 3 .1z"/><circle cx="12" cy="12" r="3"/></svg></button>\n  <button id="deleteSelected" class="tool-icon" data-tool="deleteSelected" title="Удалить выбранный объект" aria-label="Удалить выбранный объект"><svg viewBox="0 0 24 24"><path d="M4 7h16M9 7V4h6v3m-9 0l1 14h10l1-14M10 11v6m4-6v6"/></svg></button>\n  <button id="clear" class="tool-icon" data-tool="clear" title="Удалить все рисунки" aria-label="Удалить все рисунки"><svg viewBox="0 0 24 24"><path d="M5 5l14 14M19 5L5 19"/></svg></button>\n  <div class="tool-sep"></div>\n  <button id="chartGear" class="tool-icon" data-tool="chartGear" title="Настройки графика" aria-label="Настройки графика"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1-1.8 3.1-.2-.1a1.7 1.7 0 0 0-1.8.2l-.2.1h-3.6l-.1-.2a1.7 1.7 0 0 0-1.6-1.1 1.7 1.7 0 0 0-1.6 1.1l-.1.2H5.2L5 20.1a1.7 1.7 0 0 0-1.8-.2l-.2.1-1.8-3.1.1-.1A1.7 1.7 0 0 0 1.6 15l-.1-.2v-3.6l.2-.1a1.7 1.7 0 0 0 1.1-1.6 1.7 1.7 0 0 0-1.1-1.6l-.2-.1V4.2l.2-.1a1.7 1.7 0 0 0 1.8-.2l.2-.1 1.8 3.1-.1.1a1.7 1.7 0 0 0-.3 1.9l.1.2v3.6z"/></svg></button>\n </div>\n <div id="tools-bottom"><span id="saveStatus"></span></div>\n</div>\n<div id="chartSettings" hidden><strong>Настройки графика</strong><div id="settingFields"></div><button id="settingReset">По умолчанию</button> <button id="settingClose">Закрыть</button><div id="settingStatus"></div></div>\n<div id="objectTree" hidden><div id="objectTreeHeader"><span>Дерево объектов</span><button id="objectTreeClose" class="small">×</button></div><div id="objectList"></div></div>\n<div id="objectStyle" hidden><strong>Свойства объекта</strong>\n <label>Цвет <input id="objColor" type="color" value="#e8b44d"></label>\n <label>Толщина <select id="objWidth"><option value="1">1 px</option><option value="2">2 px</option><option value="3">3 px</option><option value="4">4 px</option></select></label>\n <label>Стиль <select id="objLineStyle"><option value="0">Сплошная</option><option value="1">Пунктир</option><option value="2">Точки</option></select></label>\n <label>Заливка <input id="objFill" type="range" min="0" max="45" value="10"></label>\n <label>Risk / Reward <input id="objRR" type="number" min="0.5" max="10" step="0.5" value="2"></label>\n <label>Текст <input id="objText" type="text" maxlength="120" placeholder="Текст заметки"></label>\n <div class="dialog-actions"><button id="objCancel">Отмена</button><button id="objApply">Применить</button></div>\n</div>\n<script>\nif(window.LightweightCharts){const L=LightweightCharts;const el=document.getElementById(\'chart\');const chart=L.createChart(el,{autoSize:true,layout:{background:{color:\'#0b1017\'},textColor:\'#eef3fa\',attributionLogo:true},grid:{vertLines:{visible:false},horzLines:{visible:false}},rightPriceScale:{visible:true,scaleMargins:{top:.08,bottom:.25}},timeScale:{timeVisible:true,secondsVisible:false,rightOffset:5},crosshair:{mode:0},localization:{timeFormatter:t=>new Date(t*1000).toISOString().slice(0,16).replace(\'T\',\' \')+\' ET\'}});document.documentElement.dataset.activityChartEngine=\'5.x\';function createSeries(type,options){if(typeof chart.addSeries===\'function\'&&L[type])return chart.addSeries(L[type],options);const legacy={CandlestickSeries:\'addCandlestickSeries\',HistogramSeries:\'addHistogramSeries\',LineSeries:\'addLineSeries\'}[type];if(legacy&&typeof chart[legacy]===\'function\')return chart[legacy](options);throw new Error(\'Lightweight Charts: unsupported series API (\'+type+\')\');}const candles=createSeries(\'CandlestickSeries\',{upColor:\'#00c9a7\',downColor:\'#f05260\',borderVisible:false,wickUpColor:\'#00c9a7\',wickDownColor:\'#f05260\',priceLineVisible:false,lastValueVisible:false});const volume=createSeries(\'HistogramSeries\',{priceScaleId:\'\',priceFormat:{type:\'volume\'},lastValueVisible:false,priceLineVisible:false});volume.priceScale().applyOptions({scaleMargins:{top:.79,bottom:0}});const vwap=createSeries(\'LineSeries\',{color:\'#56a4ff\',lineWidth:2,lastValueVisible:false,priceLineVisible:false,crosshairMarkerVisible:false});let extraVwap=[],lastVwapData="";\nfunction setSessionVwap(data){\n const signature=JSON.stringify(data);if(signature===lastVwapData)return;lastVwapData=signature;\n const groups=[];let group=[],day=null;\n for(const p of data){const d=Math.floor(p.time/86400);if(p.value===undefined||d!==day){if(group.length)groups.push(group);group=[];}day=d;if(Number.isFinite(p.value))group.push(p);}\n if(group.length)groups.push(group);\n vwap.setData(groups.shift()||[]);\n while(extraVwap.length>groups.length)chart.removeSeries(extraVwap.pop());for(let i=0;i<groups.length;i++){let series=extraVwap[i];if(!series){series=createSeries(\'LineSeries\',{color:prefs.vwap,lineWidth:prefs.width,lastValueVisible:false,priceLineVisible:false,crosshairMarkerVisible:false});series.applyOptions({autoscaleInfoProvider:wheelAutoscale});extraVwap.push(series);}series.setData(groups[i]);}\n}\nconst defaults={up:\'#00c9a7\',down:\'#f05260\',bg:\'#0b1017\',shade:6,vol:21,vwap:\'#56a4ff\',width:2};let prefs={...defaults};let rays=[],sessionBars=[];const sessionPrimitive={paneViews(){return [{zOrder(){return \'bottom\';},renderer(){return {draw(target){target.useBitmapCoordinateSpace(scope=>{const ctx=scope.context,ratio=scope.horizontalPixelRatio,ts=chart.timeScale(),half=ts.options().barSpacing/2;ctx.save();ctx.fillStyle=`rgba(155,160,168,${prefs.shade/100})`;let start=null,end=null;function flush(){if(start!==null){const a=Math.max(0,Math.round(start*ratio)),b=Math.min(scope.bitmapSize.width,Math.round(end*ratio));if(b>a)ctx.fillRect(a,0,b-a,scope.bitmapSize.height);}start=end=null;}const range=ts.getVisibleLogicalRange();const from=range?Math.max(0,Math.floor(range.from)-2):0,to=range?Math.min(sessionBars.length,Math.ceil(range.to)+3):sessionBars.length;for(let i=from;i<to;i++){const bar=sessionBars[i];const x=ts.timeToCoordinate(bar.time);if(bar.regular||x===null){flush();continue;}if(start===null)start=x-half;end=x+half;}flush();ctx.restore();});}};}}];}};candles.attachPrimitive(sessionPrimitive);const primitive={attached(p){this.update=p.requestUpdate;},detached(){this.update=()=>{};},update:()=>{},paneViews(){return [{renderer(){return {draw(target){target.useBitmapCoordinateSpace(scope=>{const ctx=scope.context,h=scope.horizontalPixelRatio,v=scope.verticalPixelRatio,W=scope.bitmapSize.width/h,H=scope.bitmapSize.height/v;ctx.save();\nfunction line(x1,y1,x2,y2,color,width,style=0){if([x1,y1,x2,y2].some(z=>z===null||!Number.isFinite(z)))return;ctx.strokeStyle=color;ctx.lineWidth=Math.max(1,width||1)*v;ctx.setLineDash(style===1?[6*h,3*h]:style===2?[h,3*h]:[]);ctx.beginPath();ctx.moveTo(x1*h,y1*v);ctx.lineTo(x2*h,y2*v);ctx.stroke();}\nfunction dot(x,y,color){if(x===null||y===null)return;ctx.fillStyle=color;ctx.beginPath();ctx.arc(x*h,y*v,4*h,0,Math.PI*2);ctx.fill();}\nfunction renderObject(r,isLevel=false){const type=r.type|| (r.end?\'legacyTrendRay\':\'ray\'),x1=drawingX(r.anchor),y1=candles.priceToCoordinate(r.price),x2=r.end?drawingX(r.end.time):null,y2=r.end?candles.priceToCoordinate(r.end.price):null,color=r.color||\'#e8b44d\',width=r.width||1,style=r.style||0,chosen=r===selected;\n if(type===\'hline\'){if(y1===null)return;line(0,y1,W,y1,color,width,style);if(chosen)dot(Math.min(W-8,Math.max(8,x1||12)),y1,color);return;}\n if(type===\'vline\'){if(x1===null)return;line(x1,0,x1,H,color,width,style);if(chosen)dot(x1,Math.min(H-8,Math.max(8,y1||12)),color);return;}\n if(type===\'text\'){if(x1===null||y1===null)return;const txt=String(r.text||\'Текст\');ctx.font=`${chosen?\'bold \':\'\'}13px Segoe UI`;const tw=ctx.measureText(txt).width+14,th=25,tx=Math.max(0,Math.min(W-tw,x1)),ty=Math.max(0,Math.min(H-th,y1-th));ctx.fillStyle=\'rgba(23,36,51,.94)\';ctx.strokeStyle=color;ctx.lineWidth=v;ctx.setLineDash([]);ctx.fillRect(tx*h,ty*v,tw*h,th*v);ctx.strokeRect(tx*h,ty*v,tw*h,th*v);ctx.fillStyle=\'#eef3fa\';ctx.fillText(txt,(tx+7)*h,(ty+17)*v);if(chosen)dot(x1,y1,color);return;}\n if(type===\'rectangle\')return;\n if(type===\'fib\'){if([x1,y1,x2,y2].some(z=>z===null))return;const left=Math.min(x1,x2),right=Math.max(x1,x2),levels=[0,.236,.382,.5,.618,.786,1];ctx.font=`${11*v}px Segoe UI`;levels.forEach(level=>{const price=r.price+(r.end.price-r.price)*(1-level),y=candles.priceToCoordinate(price);if(y===null)return;line(left,y,right,y,color,width,style);ctx.fillStyle=color;ctx.fillText(`${(level*100).toFixed(1).replace(\'.0\',\'\')}%`,Math.max(0,right-48)*h,Math.max(12,y-4)*v);});if(chosen){dot(x1,y1,color);dot(x2,y2,color);}return;}\n if(x1===null||y1===null)return;\n let ax=x1,ay=y1,bx=x2,by=y2;\n if(type===\'ray\'){line(ax,ay,W,ay,color,width,style);}\n else if(type===\'legacyTrendRay\'||type===\'trendRay\'||type===\'extended\'||type===\'trend\'){\n  if(bx===null||by===null)return;\n  if(type===\'trend\'){line(ax,ay,bx,by,color,width,style);}\n  else{const slope=(by-ay)/(bx-ax||1);const leftX=type===\'extended\'?0:ax;const rightX=W;line(leftX,ay+slope*(leftX-ax),rightX,ay+slope*(rightX-ax),color,width,style);}\n }\n if(chosen){dot(ax,ay,color);if(bx!==null&&by!==null)dot(bx,by,color);}\n}\nfor(const r of rays)renderObject(r,true);\nif(!hideAllDrawings)for(const r of manual)if(!r.hidden)renderObject(r,false);\nconst preview=trendStart&&trendPreview&&trendStart.time!==trendPreview.time&&[\'trend\',\'trendRay\',\'extended\',\'rectangle\',\'fib\'].includes(mode)?{type:mode,anchor:trendStart.time,price:trendStart.price,end:trendPreview,color:\'#e8b44d\'}:null;if(preview)renderObject(preview);\nctx.restore();});}};}}];}};\nlet selected=null,trendStart=null,trendPreview=null;let mode=\'\',mag=0,first=null,second=null,measuring=false,manual=[],manualLabels=[],symbol=\'\',barMap=new Map(),hideAllDrawings=false;\nconst tools=document.getElementById(\'tools\');\nconst crypto=document.body.classList.contains(\'crypto\');\nchart.applyOptions({layout:{fontSize:12,fontFamily:\'Segoe UI,Arial\'},rightPriceScale:{minimumWidth:58,entireTextOnly:false}});\nconst toggleTools=document.getElementById(\'toggleTools\');\n{tools.hidden=true;toggleTools.hidden=false;toggleTools.onclick=()=>{tools.hidden=!tools.hidden;toggleTools.title=tools.hidden?\'Показать инструменты рисования\':\'Скрыть инструменты рисования\';if(tools.hidden){closeToolMenus();document.getElementById(\'chartSettings\').hidden=true;if(mode)setMode(mode);}};}\nlet priceDigits=2;\nfunction updatePrecision(bars){if(!crypto||!bars.length)return;const p=Math.abs(bars[bars.length-1].close);if(!p)return;const digits=Math.max(2,Math.min(12,Math.ceil(-Math.log10(p))+3));if(digits!==priceDigits){priceDigits=digits;candles.applyOptions({priceFormat:{type:\'price\',precision:digits,minMove:10**(-digits)}});}chart.priceScale(\'right\').applyOptions({visible:true,minimumWidth:Math.max(58,priceDigits*8+24),entireTextOnly:false});}\n\nlet drag=null,measureWithMagnet=false;\nfunction save(){if(!symbol||symbol===\'null\')return;try{window.savedRays=window.savedRays||{};window.savedRays[symbol]=JSON.stringify(manual);window.pywebview.api.save_rays(symbol,JSON.stringify(manual)).catch(()=>{document.getElementById(\'saveStatus\').textContent=\'Ошибка сохранения\';});document.getElementById(\'saveStatus\').textContent=\'\';}catch(e){document.getElementById(\'saveStatus\').textContent=\'Ошибка сохранения\';}}\nfunction restore(){try{const a=JSON.parse(window.savedRays?.[symbol]||\'[]\');return Array.isArray(a)?a:[];}catch(e){return [];}}\nfunction redraw(){primitive.update();}\n// Wheel over the right price axis changes only the price range.\nlet wheelPriceRange=null;\nfunction wheelAutoscale(original){const info=original();return wheelPriceRange?{priceRange:{...wheelPriceRange}}:info;}\nlet wheelScaleGeneration=0;\nfunction refreshWheelScale(){\n const generation=++wheelScaleGeneration;\n const scale=chart.priceScale(\'right\');\n for(const series of [candles,vwap,...extraVwap])series.applyOptions({autoscaleInfoProvider:wheelAutoscale});\n // v4.2 has no public setter for a numeric price range. Apply the fixed\n // provider for one render, then turn native autoscaling off.\n scale.applyOptions({autoScale:true});\n if(wheelPriceRange){\n  requestAnimationFrame(()=>{\n   if(generation!==wheelScaleGeneration||!wheelPriceRange)return;\n   candles.priceToCoordinate(wheelPriceRange.minValue);\n   requestAnimationFrame(()=>{\n    if(generation!==wheelScaleGeneration||!wheelPriceRange)return;\n    scale.applyOptions({autoScale:false});redraw();\n   });\n  });\n }\n redraw();\n}\nfunction onPriceAxis(e){const r=el.getBoundingClientRect();return e.clientX-r.left>=chart.timeScale().width()&&e.clientY-r.top>=0&&e.clientY-r.top<el.clientHeight-chart.timeScale().height();}\nel.addEventListener(\'wheel\',e=>{\n if(!onPriceAxis(e)||!e.deltaY||!sessionBars.length)return;\n e.preventDefault();e.stopImmediatePropagation();\n const h=el.clientHeight-chart.timeScale().height(),m=chart.priceScale(\'right\').options().scaleMargins;\n const hi=candles.coordinateToPrice(h*m.top),lo=candles.coordinateToPrice(h*(1-m.bottom));\n if(!Number.isFinite(hi)||!Number.isFinite(lo)||hi<=lo)return;\n const center=(hi+lo)/2, factor=Math.exp(Math.max(-1,Math.min(1,e.deltaY*(e.deltaMode===1?16:e.deltaMode===2?120:1)/500))),half=(hi-lo)*factor/2;\n if(!Number.isFinite(half)||half<=Math.max(Math.abs(center)*1e-10,1e-14))return;\n wheelPriceRange={minValue:center-half,maxValue:center+half};refreshWheelScale();\n},{capture:true,passive:false});\nel.addEventListener(\'dblclick\',e=>{if(!onPriceAxis(e))return;e.preventDefault();e.stopImmediatePropagation();wheelPriceRange=null;refreshWheelScale();},true);\n\ndocument.getElementById(\'clear\').onclick=()=>{if(manual.length&&confirm(\'Удалить все объекты рисования этой акции?\')){manual=[];selected=null;labels();save();redraw();}};\ndocument.getElementById(\'style\').onclick=()=>{if(!selected){alert(\'Сначала выбери объект на графике\');return;}const r=selected;const color=prompt(\'Цвет объекта (#RRGGBB)\',r.color||\'#e8b44d\');if(color===null||!/^#[0-9a-f]{6}$/i.test(color))return;const width=prompt(\'Толщина линии (1–4)\',r.width||1);if(width===null)return;const style=prompt(\'Стиль: 0 — сплошной, 1 — пунктир, 2 — точки\',r.style||0);if(style===null)return;r.color=color;r.width=Math.max(1,Math.min(4,Number(width)||1));r.style=[0,1,2].includes(Number(style))?Number(style):0;if(objectType(r)===\'text\'){const txt=prompt(\'Текст заметки\',r.text||\'Заметка\');if(txt!==null)r.text=txt.trim().slice(0,120);}labels();save();redraw();};\nfunction labels(){manualLabels.forEach(x=>candles.removePriceLine(x));manualLabels=hideAllDrawings?[]:manual.filter(r=>!r.hidden&&[\'ray\',\'hline\'].includes(objectType(r))).map(r=>candles.createPriceLine({price:r.price,color:r.color||\'#e8b44d\',lineVisible:false,axisLabelVisible:true,title:\'\',lineWidth:1}));}\nfunction setMode(m){mode=mode===m?\'\':m;first=second=null;trendStart=trendPreview=null;measuring=false;for(const id of [\'measure\',\'ray\',\'trend\'])document.getElementById(id).classList.toggle(\'active\',mode===id);el.style.cursor=mode?\'crosshair\':\'\';redraw();}\ndocument.getElementById(\'trend\').onclick=()=>setMode(\'trend\');document.getElementById(\'measure\').onclick=()=>setMode(\'measure\');document.getElementById(\'ray\').onclick=()=>setMode(\'ray\');\nfunction intervalSeconds(){try{const tf=JSON.parse(key)?.[1];const m=String(tf).match(/^(\\d+)([mhd])$/i);if(m)return Number(m[1])*({m:60,h:3600,d:86400}[m[2].toLowerCase()]);}catch(e){}const n=sessionBars.length;return n>1?Math.max(1,sessionBars[n-1].time-sessionBars[n-2].time):60;}\nfunction timeAtIndex(i){const n=sessionBars.length;if(!n)return null;if(i>=0&&i<n)return sessionBars[i].time;return i<0?sessionBars[0].time+i*intervalSeconds():sessionBars[n-1].time+(i-n+1)*intervalSeconds();}\nfunction indexAtTime(t){const n=sessionBars.length;if(!n)return null;let lo=0,hi=n;while(lo<hi){const m=(lo+hi)>>1;if(sessionBars[m].time<t)lo=m+1;else hi=m;}if(lo<n&&sessionBars[lo].time===t)return lo;if(lo===0)return (t-sessionBars[0].time)/intervalSeconds();if(lo===n)return n-1+(t-sessionBars[n-1].time)/intervalSeconds();return lo-1+(t-sessionBars[lo-1].time)/(sessionBars[lo].time-sessionBars[lo-1].time);}\nfunction drawingX(t){const ts=chart.timeScale(),x=ts.timeToCoordinate(t);if(x!==null)return x;const i=indexAtTime(t);return i===null?null:ts.logicalToCoordinate(i);}\nfunction point(e,snap=true){const rect=el.getBoundingClientRect(),x=e.clientX-rect.left,y=e.clientY-rect.top,ts=chart.timeScale();if(x<0||x>=ts.width()||y<0||y>=el.clientHeight-ts.height())return null;const logical=ts.coordinateToLogical(x),p=candles.coordinateToPrice(y);if(logical===null||p===null)return null;const i=Math.round(logical),bar=sessionBars[i];const time=timeAtIndex(i);if(time===null)return null;let price=p,snapped=false;if(bar&&snap&&mag){let bestDistance=Infinity;for(const value of [bar.open,bar.high,bar.low,bar.close]){if(!Number.isFinite(value))continue;const cy=candles.priceToCoordinate(value);if(!Number.isFinite(cy))continue;const distance=Math.abs(cy-y);if(distance<bestDistance){bestDistance=distance;price=value;}}snapped=bestDistance<=(mag===2?200:80);if(!snapped)price=p;}return {time,price,index:i,x,y,snapped};}\nfunction objectType(r){return r.type||(r.end?\'legacyTrendRay\':\'ray\');}\nfunction geometry(r){const type=objectType(r),x=drawingX(r.anchor),y=candles.priceToCoordinate(r.price);if(x===null||y===null)return null;let slope=0;if(r.end){const xx=drawingX(r.end.time),yy=candles.priceToCoordinate(r.end.price);if(xx===null||yy===null||Math.abs(xx-x)<.01)return null;slope=(yy-y)/(xx-x);}return {x,y,slope};}\nfunction segmentDistance(p,x1,y1,x2,y2){const dx=x2-x1,dy=y2-y1,l=dx*dx+dy*dy;if(!l)return Math.hypot(p.x-x1,p.y-y1);const t=Math.max(0,Math.min(1,((p.x-x1)*dx+(p.y-y1)*dy)/l));return Math.hypot(p.x-(x1+t*dx),p.y-(y1+t*dy));}\nfunction hit(p){for(let i=manual.length-1;i>=0;i--){const r=manual[i],type=objectType(r),x1=drawingX(r.anchor),y1=candles.priceToCoordinate(r.price),x2=r.end?drawingX(r.end.time):null,y2=r.end?candles.priceToCoordinate(r.end.price):null;if(type===\'hline\'&&y1!==null&&Math.abs(p.y-y1)<9)return i;if(type===\'vline\'&&x1!==null&&Math.abs(p.x-x1)<9)return i;if(type===\'text\'&&x1!==null&&y1!==null&&p.x>=x1-4&&p.x<=x1+170&&p.y>=y1-32&&p.y<=y1+5)return i;if(type===\'rectangle\'&&[x1,y1,x2,y2].every(Number.isFinite)){const l=Math.min(x1,x2),rgt=Math.max(x1,x2),t=Math.min(y1,y2),b=Math.max(y1,y2);if(p.x>=l-8&&p.x<=rgt+8&&p.y>=t-8&&p.y<=b+8)return i;}\n if(type===\'fib\'&&[x1,y1,x2,y2].every(Number.isFinite)){const l=Math.min(x1,x2),rgt=Math.max(x1,x2);for(const q of [0,.236,.382,.5,.618,.786,1]){const price=r.price+(r.end.price-r.price)*(1-q),yy=candles.priceToCoordinate(price);if(yy!==null&&p.x>=l-8&&p.x<=rgt+8&&Math.abs(p.y-yy)<8)return i;}}\n if([\'trend\',\'trendRay\',\'legacyTrendRay\',\'extended\'].includes(type)&&[x1,y1,x2,y2].every(Number.isFinite)){const xa=type===\'extended\'?0:x1,xb=type===\'trend\'?x2:el.clientWidth,ya=y1+(y2-y1)*(xa-x1)/(x2-x1||1),yb=y1+(y2-y1)*(xb-x1)/(x2-x1||1);if(segmentDistance(p,xa,ya,xb,yb)<9)return i;}\n if(type===\'ray\'&&x1!==null&&y1!==null&&p.x>=x1-8&&Math.abs(p.y-y1)<9)return i;\n }return -1;}\nfunction stop(e){e.preventDefault();e.stopImmediatePropagation();}\nfunction labels(){manualLabels.forEach(x=>candles.removePriceLine(x));manualLabels=manual.filter(r=>{const t=objectType(r);return t===\'ray\'||t===\'hline\';}).map(r=>candles.createPriceLine({price:r.price,color:r.color||\'#e8b44d\',lineVisible:false,axisLabelVisible:true,title:\'\',lineWidth:1}));}\nconst modeIds=[\'select\',\'trend\',\'ray\',\'trendRay\',\'hline\',\'vline\',\'extended\',\'rectangle\',\'fib\',\'text\',\'measure\'];\nfunction setMode(m){mode=mode===m?\'\':m;first=second=null;trendStart=trendPreview=null;measuring=false;for(const id of modeIds){const elBtn=document.getElementById(id);if(elBtn)elBtn.classList.toggle(\'active\',mode===id||(id===\'select\'&&!mode));}el.style.cursor=mode?\'crosshair\':\'\';redraw();}\nfor(const id of modeIds){const b=document.getElementById(id);if(b)b.onclick=()=>setMode(id===\'select\'?\'\':id);}\n\nfunction intervalSeconds(){try{const tf=JSON.parse(key)?.[1];const m=String(tf).match(/^(\\d+)([mhd])$/i);if(m)return Number(m[1])*({m:60,h:3600,d:86400}[m[2].toLowerCase()]);}catch(e){}const n=sessionBars.length;return n>1?Math.max(1,sessionBars[n-1].time-sessionBars[n-2].time):60;}\nfunction timeAtIndex(i){const n=sessionBars.length;if(!n)return null;if(i>=0&&i<n)return sessionBars[i].time;return i<0?sessionBars[0].time+i*intervalSeconds():sessionBars[n-1].time+(i-n+1)*intervalSeconds();}\nfunction indexAtTime(t){const n=sessionBars.length;if(!n)return null;let lo=0,hi=n;while(lo<hi){const m=(lo+hi)>>1;if(sessionBars[m].time<t)lo=m+1;else hi=m;}if(lo<n&&sessionBars[lo].time===t)return lo;if(lo===0)return (t-sessionBars[0].time)/intervalSeconds();if(lo===n)return n-1+(t-sessionBars[n-1].time)/intervalSeconds();return lo-1+(t-sessionBars[lo-1].time)/(sessionBars[lo].time-sessionBars[lo-1].time);}\nfunction drawingX(t){const ts=chart.timeScale(),x=ts.timeToCoordinate(t);if(x!==null)return x;const i=indexAtTime(t);return i===null?null:ts.logicalToCoordinate(i);}\nfunction point(e,snap=true){const rect=el.getBoundingClientRect(),x=e.clientX-rect.left,y=e.clientY-rect.top,ts=chart.timeScale();if(x<0||x>=ts.width()||y<0||y>=el.clientHeight-ts.height())return null;const logical=ts.coordinateToLogical(x),p=candles.coordinateToPrice(y);if(logical===null||p===null)return null;const i=Math.round(logical),bar=sessionBars[i];const time=timeAtIndex(i);if(time===null)return null;let price=p,snapped=false;if(bar&&snap&&mag){let bestDistance=Infinity;for(const value of [bar.open,bar.high,bar.low,bar.close]){if(!Number.isFinite(value))continue;const cy=candles.priceToCoordinate(value);if(!Number.isFinite(cy))continue;const distance=Math.abs(cy-y);if(distance<bestDistance){bestDistance=distance;price=value;}}snapped=bestDistance<=(mag===2?200:80);if(!snapped)price=p;}return {time,price,index:i,x,y,snapped};}\nfunction beginDrag(r,p){const type=objectType(r),x=drawingX(r.anchor),y=candles.priceToCoordinate(r.price),ex=r.end?drawingX(r.end.time):null,ey=r.end?candles.priceToCoordinate(r.end.price):null;let part=\'move\';if(![\'hline\',\'vline\',\'ray\',\'text\'].includes(type)&&x!==null&&y!==null&&Math.hypot(p.x-x,p.y-y)<10)part=\'start\';if(r.end&&ex!==null&&ey!==null&&Math.hypot(p.x-ex,p.y-ey)<10)part=\'end\';drag={r,part,p,original:JSON.parse(JSON.stringify(r))};}\nfunction applyDrag(p){const {r,part,original}=drag,type=objectType(original),di=p.index-drag.p.index,dp=p.price-drag.p.price;if(type===\'hline\'){r.price=original.price+dp;return;}if(type===\'vline\'){r.anchor=timeAtIndex(Math.round(indexAtTime(original.anchor)+di));return;}if(type===\'ray\'||type===\'text\'){r.anchor=timeAtIndex(Math.round(indexAtTime(original.anchor)+di));r.price=original.price+dp;return;}if(part===\'start\'){r.anchor=p.time;r.price=p.price;}else if(part===\'end\'&&original.end){r.end={time:p.time,price:p.price};}else{const i=indexAtTime(original.anchor),j=original.end?indexAtTime(original.end.time):null;if(i!==null){r.anchor=timeAtIndex(Math.round(i+di));r.price=original.price+dp;}if(original.end&&j!==null)r.end={time:timeAtIndex(Math.round(j+di)),price:original.end.price+dp};}}\nfunction makeTwoPoint(type,a,b){return {type,anchor:a.time,price:a.price,end:{time:b.time,price:b.price},color:\'#e8b44d\',width:1,style:0};}\nel.tabIndex=0;el.style.outline=\'none\';\nel.addEventListener(\'pointerdown\',e=>{const p=point(e,e.button!==1);if(!p)return;el.focus({preventScroll:true});const idx=hit(p);if(e.button===1){stop(e);if(idx>=0&&!mode){manual.splice(idx,1);selected=null;labels();save();redraw();return;}first=second=p;measureWithMagnet=false;measuring=true;scheduleMagnetPreview(e);redraw();return;}if(e.button!==0)return;\n if(mode===\'ray\'||mode===\'hline\'||mode===\'vline\'){stop(e);const obj={type:mode,anchor:p.time,price:p.price,color:\'#e8b44d\',width:1,style:0};manual.push(obj);selected=obj;labels();save();setMode(mode);return;}\n if(mode===\'text\'){stop(e);const text=prompt(\'Текст заметки на графике:\',\'Заметка\');if(text!==null&&text.trim()){const obj={type:\'text\',anchor:p.time,price:p.price,text:text.trim().slice(0,120),color:\'#e8b44d\',width:1,style:0};manual.push(obj);selected=obj;save();}setMode(\'text\');return;}\n if([\'trend\',\'trendRay\',\'extended\',\'rectangle\',\'fib\'].includes(mode)){stop(e);if(!trendStart){trendStart=p;trendPreview=p;redraw();}else if(p.time!==trendStart.time||Math.abs(p.price-trendStart.price)>1e-12){const obj=makeTwoPoint(mode,trendStart,p);manual.push(obj);selected=obj;labels();save();setMode(mode);}return;}\n if(mode===\'measure\'){stop(e);first=p;second=p;measureWithMagnet=true;measuring=true;try{el.setPointerCapture(e.pointerId);}catch(_){}scheduleMagnetPreview(e);redraw();return;}\n selected=idx>=0?manual[idx]:null;first=second=null;updateObjectTree();if(selected){stop(e);beginDrag(selected,p);el.setPointerCapture(e.pointerId);}redraw();},true);\nel.addEventListener(\'pointermove\',e=>{const p=point(e,!measuring||measureWithMagnet);if(drag&&p){stop(e);applyDrag(p);labels();redraw();return;}if(measuring&&p){second=p;redraw();}if(p&&[\'trend\',\'trendRay\',\'extended\',\'rectangle\',\'fib\'].includes(mode)&&trendStart){trendPreview=p;redraw();}},true);\nwindow.addEventListener(\'pointerup\',e=>{if(drag){drag=null;save();redraw();}if((e.button===1||e.button===0&&mode===\'measure\')&&measuring){measuring=false;redraw();}});el.addEventListener(\'auxclick\',e=>{if(e.button===1)stop(e);},true);\nwindow.addEventListener(\'keydown\',e=>{if(e.key===\'Delete\'&&selected){stop(e);manual=manual.filter(r=>r!==selected);selected=null;labels();save();redraw();}if(e.key===\'Escape\'){if(mode)setMode(mode);else{selected=null;first=second=null;measuring=false;redraw();}}},true);\nconst drawTools={paneViews(){return [{renderer(){return {draw(target){target.useMediaCoordinateSpace(({context:c,mediaSize:s})=>{if(!first||!second)return;const ts=chart.timeScale(),x=drawingX(first.time),xx=drawingX(second.time),y=candles.priceToCoordinate(first.price),yy=candles.priceToCoordinate(second.price);if([x,xx,y,yy].some(v=>v===null))return;const delta=second.price-first.price,pct=first.price?delta/first.price*100:0,col=delta>=0?\'#56a4ff\':\'#f05260\';const bars=Math.abs((indexAtTime(second.time)??0)-(indexAtTime(first.time)??0));const secs=Math.abs(second.time-first.time);const dur=secs>=86400?`${(secs/86400).toFixed(1)} дн.`:secs>=3600?`${(secs/3600).toFixed(1)} ч.`:secs>=60?`${Math.round(secs/60)} мин.`:`${Math.round(secs)} сек.`;const l1=`${delta>0?\'+\':\'\'}${delta.toFixed(priceDigits)} (${pct>0?\'+\':\'\'}${pct.toFixed(2)}%)`;const l2=`${bars.toFixed(0)} свечей · ${dur}`;c.save();c.fillStyle=delta>=0?\'rgba(0,201,167,.10)\':\'rgba(240,82,89,.10)\';c.fillRect(Math.min(x,xx),Math.min(y,yy),Math.abs(xx-x),Math.abs(yy-y));c.globalAlpha=.85;c.strokeStyle=col;c.lineWidth=1;c.strokeRect(Math.min(x,xx),Math.min(y,yy),Math.abs(xx-x),Math.abs(yy-y));c.font=\'12px Segoe UI\';const w=Math.max(c.measureText(l1).width,c.measureText(l2).width)+16,tx=Math.max(0,Math.min(s.width-w,(x+xx-w)/2)),ty=Math.max(0,Math.min(s.height-42,Math.min(y,yy)-43));c.fillStyle=\'#172433\';c.globalAlpha=.96;c.fillRect(tx,ty,w,38);c.strokeStyle=col;c.strokeRect(tx,ty,w,38);c.globalAlpha=1;c.fillStyle=col;c.fillText(l1,tx+8,ty+15);c.fillStyle=\'#d5dfeb\';c.font=\'11px Segoe UI\';c.fillText(l2,tx+8,ty+30);c.restore();});}};}}];}};candles.attachPrimitive(primitive);candles.attachPrimitive(drawTools);\n\nconst fields=[[\'up\',\'Растущие свечи\',\'color\'],[\'down\',\'Падающие свечи\',\'color\'],[\'bg\',\'Фон\',\'color\'],[\'shade\',\'Прозрачность зон, %\',\'range\',0,60],[\'vol\',\'Высота объёмов, %\',\'range\',5,45],[\'vwap\',\'Цвет VWAP\',\'color\'],[\'width\',\'Толщина VWAP\',\'range\',1,4]];\nconst panel=document.getElementById(\'chartSettings\'), inputs={};\nfunction applyPrefs(){chart.applyOptions({layout:{background:{color:prefs.bg}},grid:{vertLines:{visible:false},horzLines:{visible:false}},rightPriceScale:{scaleMargins:{top:.08,bottom:Math.min(.5,prefs.vol/100+.04)}}});candles.applyOptions({upColor:prefs.up,downColor:prefs.down,wickUpColor:prefs.up,wickDownColor:prefs.down});volume.priceScale().applyOptions({scaleMargins:{top:1-prefs.vol/100,bottom:0}});for(const series of [vwap,...extraVwap])series.applyOptions({color:prefs.vwap,lineWidth:prefs.width});volume.setData(sessionBars.map(x=>({time:x.time,value:x.volume,color:x.close>=x.open?prefs.up:prefs.down})));redraw();}\nfunction syncFields(){for(const [k,,,] of fields){inputs[k].value=prefs[k];if(inputs[k].nextElementSibling)inputs[k].nextElementSibling.textContent=prefs[k];}}\nfunction persistPrefs(){const status=document.getElementById(\'settingStatus\');try{window.pywebview.api.save_chart_settings(JSON.stringify(prefs)).then(()=>status.textContent=\'Сохранено\').catch(()=>status.textContent=\'Ошибка сохранения\');}catch(e){status.textContent=\'Ошибка сохранения\';}}\nfor(const [k,label,type,min,max] of fields){const row=document.createElement(\'label\');row.append(document.createTextNode(label));const input=document.createElement(\'input\');input.type=type;if(type===\'range\'){input.min=min;input.max=max;input.step=1;}input.value=prefs[k];row.append(input);if(type===\'range\'){const out=document.createElement(\'span\');out.textContent=prefs[k];row.append(out);}inputs[k]=input;input.oninput=()=>{prefs[k]=type===\'range\'?Number(input.value):input.value;if(input.nextElementSibling)input.nextElementSibling.textContent=prefs[k];applyPrefs();};input.onchange=persistPrefs;document.getElementById(\'settingFields\').append(row);}\nwindow.restoreChartSettings=raw=>{for(const [k,,type,min,max] of fields){const v=raw?.[k];if(type===\'color\'&&typeof v===\'string\'&&/^#[0-9a-f]{6}$/i.test(v))prefs[k]=v;else if(type===\'range\'&&Number.isInteger(v)&&v>=min&&v<=max)prefs[k]=v;}syncFields();applyPrefs();};\ndocument.getElementById(\'chartGear\').onclick=()=>{panel.hidden=!panel.hidden;};document.getElementById(\'settingClose\').onclick=()=>{panel.hidden=true;persistPrefs();};document.getElementById(\'settingReset\').onclick=()=>{prefs={...defaults};syncFields();applyPrefs();persistPrefs();};\n\nlet key=\'\',old=\'\',lines=[],levelSignature="",views={},updating=false,lastHistory=0; setInterval(()=>{if(!crypto||updating||!sessionBars.length||!key||key===\'null\')return;const r=chart.timeScale().getVisibleLogicalRange();if(r&&r.from<100&&Date.now()-lastHistory>1200&&window.pywebview?.api){lastHistory=Date.now();window.pywebview.api.request_history(key);}},1200); chart.timeScale().subscribeVisibleLogicalRangeChange(r=>{if(updating||!r||!key||key===\'null\'||!sessionBars.length)return; if(r.from<(crypto?100:12)&&Date.now()-lastHistory>(crypto?1200:2500)&&window.pywebview?.api){lastHistory=Date.now();window.pywebview.api.request_history(key);}}); window.applyData=d=>{const k=JSON.stringify(d.key),b=JSON.stringify(d.bars); if(k!==key)clearMagnetPreview(true); updating=true; if(k!==key&&wheelPriceRange){wheelPriceRange=null;refreshWheelScale();} const previousBars=sessionBars; const priorRange=chart.timeScale().getVisibleLogicalRange(); if(k!==key&&key&&key!==\'null\'&&priorRange&&previousBars.length){views[key]={range:priorRange,anchor:previousBars[0].time};const keys=Object.keys(views);if(keys.length>100)delete views[keys[0]];}const sym=JSON.stringify(d.key?.[0]??null);if(sym!==symbol){symbol=sym;manual=restore();resetHistory();selected=null;drag=null;trendStart=trendPreview=null;labels();first=second=null;measuring=false;}if(b!==old||k!==key){barMap=new Map(d.bars.map(x=>[x.time,x]));sessionBars=d.bars;updatePrecision(d.bars);const range=chart.timeScale().getVisibleLogicalRange();const candlePoint=({time,open,high,low,close})=>({time,open,high,low,close});const volumePoint=x=>({time:x.time,value:x.volume,color:x.close>=x.open?prefs.up:prefs.down});const n=previousBars.length;const incremental=k===key&&n>0&&d.bars.length>=n&&d.bars.length<=n+1&&previousBars.slice(0,-1).every((x,i)=>{const y=d.bars[i];return x.time===y.time&&x.open===y.open&&x.high===y.high&&x.low===y.low&&x.close===y.close&&x.volume===y.volume&&x.regular===y.regular&&x.volumeColor===y.volumeColor;})&&previousBars[n-1].time===d.bars[n-1].time;if(incremental){for(const x of d.bars.slice(n-1)){candles.update(candlePoint(x));volume.update(volumePoint(x));}}else{candles.setData(d.bars.map(candlePoint));volume.setData(d.bars.map(volumePoint));}setSessionVwap(d.vwap);if(d.bars.length){const saved=k!==key?views[k]:(range&&previousBars.length?{range,anchor:previousBars[0].time}:null);const shift=saved?d.bars.findIndex(x=>x.time===saved.anchor):-1;if(saved&&shift>=0)chart.timeScale().setVisibleLogicalRange({from:saved.range.from+shift,to:saved.range.to+shift});else chart.timeScale().setVisibleLogicalRange({from:Math.max(0,d.bars.length-60),to:d.bars.length+5});}old=b;}key=k;if(magnetPreviewPointer&&canPreviewMagnet()&&!magnetPreviewFrame)magnetPreviewFrame=requestAnimationFrame(renderMagnetPreview);const levels=d.levels.slice();const last=d.bars[d.bars.length-1];if(last){const quote=levels.find(x=>x.current);if(quote){quote.anchor=last.time;if(!crypto)quote.color=quote.price>=last.open?prefs.up:prefs.down;}else levels.push({price:last.close,title:\'\',color:last.close>=last.open?prefs.up:prefs.down,anchor:last.time,current:true});}const ls=JSON.stringify(levels);if(ls!==levelSignature){levelSignature=ls;rays=levels.filter(x=>x.anchor!==undefined);while(lines.length>levels.length)candles.removePriceLine(lines.pop());levels.forEach(({current,anchor,...x},i)=>{const opts={...x,lineWidth:1,lineStyle:current?1:2,lineVisible:anchor===undefined,axisLabelVisible:true};if(lines[i])lines[i].applyOptions(opts);else lines.push(candles.createPriceLine(opts));});}if(wheelPriceRange&&chart.priceScale(\'right\').options().autoScale)refreshWheelScale();primitive.update();updating=false;};chart.subscribeCrosshairMove(p=>{const x=p.seriesData.get(candles);document.getElementById(\'msg\').textContent=x?`O ${x.open.toFixed(priceDigits)} H ${x.high.toFixed(priceDigits)} L ${x.low.toFixed(priceDigits)} C ${x.close.toFixed(priceDigits)}`:\'\'});\n\n// Activity Scanner advanced drawing layer (TradingView-inspired interactions).\n// Existing drawing formats remain compatible and continue to be saved per symbol.\nlet drawingLocked=false,stayDrawingMode=false,brushDrawing=false,brushObject=null,advancedDraft=null;\nlet undoStack=[],redoStack=[],historyCurrent=JSON.stringify(manual);\nconst persistDrawingSave=save;\nfunction resetHistory(){undoStack=[];redoStack=[];historyCurrent=JSON.stringify(manual);updateObjectTree();}\nfunction updateObjectTree(){\n const list=document.getElementById(\'objectList\');if(!list)return;list.replaceChildren();\n if(!manual.length){const empty=document.createElement(\'div\');empty.textContent=\'На графике пока нет рисунков\';empty.style.cssText=\'color:#8192a5;padding:12px 4px;font-size:12px\';list.append(empty);return;}\n const names={trend:\'Трендовая линия\',ray:\'Горизонтальный луч\',trendRay:\'Наклонный луч\',extended:\'Продлённая линия\',hline:\'Горизонтальная линия\',vline:\'Вертикальная линия\',rectangle:\'Прямоугольник\',ellipse:\'Эллипс\',triangle:\'Треугольник\',path:\'Ломаная линия\',channel:\'Параллельный канал\',pitchfork:\'Вилы Эндрюса\',fib:\'Коррекция Fibonacci\',fibExt:\'Расширение Fibonacci\',brush:\'Кисть\',arrow:\'Стрелка\',text:\'Текст\',long:\'Long Position\',short:\'Short Position\'};\n manual.forEach((obj,i)=>{const row=document.createElement(\'div\');row.className=\'object-row\';const name=document.createElement(\'button\');name.className=\'object-name\'+(obj===selected?\' selected\':\'\');name.textContent=`${i+1}. ${names[objectType(obj)]||objectType(obj)||\'Объект\'}`;name.onclick=()=>{selected=obj;updateObjectTree();redraw();};const eye=document.createElement(\'button\');eye.className=\'small\';eye.textContent=obj.hidden?\'◌\':\'◉\';eye.title=obj.hidden?\'Показать объект\':\'Скрыть объект\';eye.onclick=()=>{obj.hidden=!obj.hidden;save();redraw();};const del=document.createElement(\'button\');del.className=\'small\';del.textContent=\'×\';del.title=\'Удалить объект\';del.onclick=()=>{manual=manual.filter(x=>x!==obj);if(selected===obj)selected=null;labels();save();redraw();};row.append(name,eye,del);list.append(row);});\n}\nsave=function(){const state=JSON.stringify(manual);if(state!==historyCurrent){undoStack.push(historyCurrent);if(undoStack.length>100)undoStack.shift();redoStack=[];historyCurrent=state;}persistDrawingSave();updateObjectTree();};\nfunction restoreHistoryState(state){manual=JSON.parse(state||\'[]\');selected=null;drag=null;labels();historyCurrent=JSON.stringify(manual);persistDrawingSave();updateObjectTree();redraw();}\nfunction undoDrawing(){if(!undoStack.length)return;redoStack.push(JSON.stringify(manual));restoreHistoryState(undoStack.pop());}\nfunction redoDrawing(){if(!redoStack.length)return;undoStack.push(JSON.stringify(manual));restoreHistoryState(redoStack.pop());}\n\nconst originalHit=hit;\nhit=function(p){if(drawingLocked||hideAllDrawings||String(mode).startsWith(\'adv:\'))return -1;return originalHit(p);};\nconst originalApplyDrag=applyDrag;\nfunction drawingTimePoint(t,p){return {time:t,price:p};}\nfunction shiftedTime(t,di){const i=indexAtTime(t);return i===null?t:timeAtIndex(Math.round(i+di));}\nfunction recalcPosition(obj){const risk=Math.abs(obj.price-obj.end.price);const rr=Number(obj.rr)||2;obj.targetPrice=obj.type===\'long\'?obj.price+risk*rr:obj.price-risk*rr;}\nfunction advMakeTwoPoint(type,a,b){\n const obj={type,anchor:a.time,price:a.price,end:{time:b.time,price:b.price},color:\'#e8b44d\',width:2,style:0,fillOpacity:10};\n if(type===\'long\'||type===\'short\'){obj.rr=2;recalcPosition(obj);}return obj;\n}\nfunction advMakeThreePoint(type,a,b,c){\n const obj={type,anchor:a.time,price:a.price,end:{time:b.time,price:b.price},color:\'#e8b44d\',width:2,style:0,fillOpacity:9};\n if(type===\'channel\'){\n  const ia=indexAtTime(a.time),ib=indexAtTime(b.time),ic=indexAtTime(c.time),den=(ib-ia)||1;\n  const baseAtC=a.price+(b.price-a.price)*((ic-ia)/den);obj.offsetPrice=c.price-baseAtC;\n }else if(type===\'fibExt\'||type===\'triangle\'||type===\'pitchfork\'){obj.pointC={time:c.time,price:c.price};}\n return obj;\n}\nfunction rgba(hex,alpha){const m=/^#([0-9a-f]{6})$/i.exec(hex||\'\');if(!m)return `rgba(232,180,77,${alpha})`;const n=parseInt(m[1],16);return `rgba(${n>>16},${(n>>8)&255},${n&255},${alpha})`;}\nfunction coordPoint(p){if(!p)return null;const x=drawingX(p.time),y=candles.priceToCoordinate(p.price);return x===null||y===null?null:{x,y};}\nfunction drawAdvLine(ctx,a,b,color,width,style,h,v){if(!a||!b)return;ctx.beginPath();ctx.strokeStyle=color;ctx.lineWidth=Math.max(1,width||1)*v;ctx.setLineDash(style===1?[6*h,4*h]:style===2?[1.5*h,3*h]:[]);ctx.moveTo(a.x*h,a.y*v);ctx.lineTo(b.x*h,b.y*v);ctx.stroke();ctx.setLineDash([]);}\nfunction drawAdvHandle(ctx,p,color,h,v){if(!p)return;ctx.beginPath();ctx.fillStyle=\'#eaf3ff\';ctx.strokeStyle=color;ctx.lineWidth=1.5*v;ctx.arc(p.x*h,p.y*v,4.2*h,0,Math.PI*2);ctx.fill();ctx.stroke();}\nfunction drawAdvancedObject(ctx,obj,h,v,W,H){\n if(!obj||obj.hidden)return;\n const type=obj.type,color=obj.color||\'#e8b44d\',width=obj.width||2,style=obj.style||0,opacity=Math.max(0,Math.min(45,Number(obj.fillOpacity??10)))/100;\n const a=coordPoint({time:obj.anchor,price:obj.price}),b=obj.end?coordPoint(obj.end):null,chosen=obj===selected;\n const fill=(alpha=opacity)=>rgba(color,alpha),dash=style===1?[6*h,4*h]:style===2?[1.5*h,3*h]:[];\n const handles=pts=>{if(chosen)pts.filter(Boolean).forEach(p=>drawAdvHandle(ctx,p,color,h,v));};\n if(type===\'brush\'||type===\'path\'){\n  const raw=type===\'brush\'?(obj.points||[]):(obj.points||[]);\n  const pts=raw.map(coordPoint).filter(Boolean);if(pts.length<2)return;\n  ctx.save();ctx.beginPath();ctx.strokeStyle=color;ctx.lineWidth=width*v;ctx.lineCap=\'round\';ctx.lineJoin=\'round\';ctx.setLineDash(dash);ctx.moveTo(pts[0].x*h,pts[0].y*v);\n  if(type===\'brush\'){\n   for(let i=1;i<pts.length;i++){const prev=pts[i-1],cur=pts[i],mx=(prev.x+cur.x)/2,my=(prev.y+cur.y)/2;ctx.quadraticCurveTo(prev.x*h,prev.y*v,mx*h,my*v);}\n   const last=pts[pts.length-1];ctx.lineTo(last.x*h,last.y*v);\n  }else{for(let i=1;i<pts.length;i++)ctx.lineTo(pts[i].x*h,pts[i].y*v);}\n  ctx.stroke();ctx.setLineDash([]);handles(type===\'brush\'?[pts[0],pts[pts.length-1]]:pts);ctx.restore();return;\n }\n if(!a)return;\n if(type===\'rectangle\'&&b){const left=Math.min(a.x,b.x),right=Math.max(a.x,b.x),top=Math.min(a.y,b.y),bottom=Math.max(a.y,b.y);ctx.save();ctx.fillStyle=fill();ctx.fillRect(left*h,top*v,Math.max(1,right-left)*h,Math.max(1,bottom-top)*v);ctx.strokeStyle=color;ctx.lineWidth=width*v;ctx.setLineDash(dash);ctx.strokeRect(left*h,top*v,Math.max(1,right-left)*h,Math.max(1,bottom-top)*v);ctx.setLineDash([]);handles([a,b,{x:left,y:top},{x:right,y:top},{x:left,y:bottom},{x:right,y:bottom}]);ctx.restore();return;}\n if(type===\'ellipse\'&&b){const cx=(a.x+b.x)/2,cy=(a.y+b.y)/2,rx=Math.max(1,Math.abs(b.x-a.x)/2),ry=Math.max(1,Math.abs(b.y-a.y)/2);ctx.save();ctx.beginPath();ctx.ellipse(cx*h,cy*v,rx*h,ry*v,0,0,Math.PI*2);ctx.fillStyle=fill();ctx.fill();ctx.strokeStyle=color;ctx.lineWidth=width*v;ctx.setLineDash(dash);ctx.stroke();ctx.setLineDash([]);handles([a,b,{x:a.x,y:b.y},{x:b.x,y:a.y}]);ctx.restore();return;}\n if(type===\'triangle\'&&b&&obj.pointC){const c=coordPoint(obj.pointC);if(!c)return;ctx.save();ctx.beginPath();ctx.moveTo(a.x*h,a.y*v);ctx.lineTo(b.x*h,b.y*v);ctx.lineTo(c.x*h,c.y*v);ctx.closePath();ctx.fillStyle=fill();ctx.fill();ctx.strokeStyle=color;ctx.lineWidth=width*v;ctx.setLineDash(dash);ctx.stroke();ctx.setLineDash([]);handles([a,b,c]);ctx.restore();return;}\n if(type===\'arrow\'&&b){ctx.save();drawAdvLine(ctx,a,b,color,width,style,h,v);const ang=Math.atan2((b.y-a.y)*v,(b.x-a.x)*h),len=11*h;ctx.beginPath();ctx.moveTo(b.x*h,b.y*v);ctx.lineTo(b.x*h-len*Math.cos(ang-.48),b.y*v-len*Math.sin(ang-.48));ctx.lineTo(b.x*h-len*Math.cos(ang+.48),b.y*v-len*Math.sin(ang+.48));ctx.closePath();ctx.fillStyle=color;ctx.fill();handles([a,b]);ctx.restore();return;}\n if(type===\'channel\'&&b){const y1=candles.priceToCoordinate(obj.price+(obj.offsetPrice||0)),y2=candles.priceToCoordinate(obj.end.price+(obj.offsetPrice||0));if(y1===null||y2===null)return;const c1={x:a.x,y:y1},c2={x:b.x,y:y2};ctx.save();ctx.beginPath();ctx.moveTo(a.x*h,a.y*v);ctx.lineTo(b.x*h,b.y*v);ctx.lineTo(c2.x*h,c2.y*v);ctx.lineTo(c1.x*h,c1.y*v);ctx.closePath();ctx.fillStyle=fill();ctx.fill();drawAdvLine(ctx,a,b,color,width,style,h,v);drawAdvLine(ctx,c1,c2,color,width,style,h,v);handles([a,b,c1,c2]);ctx.restore();return;}\n if(type===\'pitchfork\'&&b&&obj.pointC){\n  const c=coordPoint(obj.pointC),ia=indexAtTime(obj.anchor),ib=indexAtTime(obj.end.time),ic=indexAtTime(obj.pointC.time);\n  if(!c||ia===null||ib===null||ic===null)return;\n  const mid=coordPoint({time:timeAtIndex((ib+ic)/2),price:(obj.end.price+obj.pointC.price)/2});if(!mid)return;\n  const slope=(mid.y-a.y)/(mid.x-a.x||1),endAt=p=>({x:W,y:p.y+slope*(W-p.x)});\n  ctx.save();drawAdvLine(ctx,a,endAt(a),color,width,style,h,v);drawAdvLine(ctx,b,endAt(b),color,width,style,h,v);drawAdvLine(ctx,c,endAt(c),color,width,style,h,v);handles([a,b,c]);ctx.restore();return;\n }\n if(type===\'fibExt\'&&b&&obj.pointC){const c=coordPoint(obj.pointC);if(!c)return;const impulse=obj.end.price-obj.price,levels=[0,.618,1,1.272,1.618,2,2.618];ctx.save();drawAdvLine(ctx,a,b,\'#8294a8\',1,2,h,v);for(const lv of levels){const price=obj.pointC.price+impulse*lv,y=candles.priceToCoordinate(price);if(y===null)continue;drawAdvLine(ctx,c,{x:W,y},color,width,lv===1?0:2,h,v);ctx.fillStyle=color;ctx.font=`${11*v}px Segoe UI`;ctx.fillText(`${Math.round(lv*1000)/10}%  ${price.toFixed(priceDigits)}`,Math.max(3,c.x+5)*h,Math.max(12,y-4)*v);}handles([a,b,c]);ctx.restore();return;}\n if((type===\'long\'||type===\'short\')&&b){const yEntry=a.y,yStop=b.y,yTarget=candles.priceToCoordinate(obj.targetPrice);if(yTarget===null)return;const left=Math.min(a.x,b.x),right=Math.max(a.x,b.x),topR=Math.min(yEntry,yStop),bottomR=Math.max(yEntry,yStop),topW=Math.min(yEntry,yTarget),bottomW=Math.max(yEntry,yTarget);ctx.save();ctx.fillStyle=rgba(\'#f05260\',Math.max(.08,opacity));ctx.fillRect(left*h,topR*v,Math.max(2,right-left)*h,Math.max(1,bottomR-topR)*v);ctx.fillStyle=rgba(\'#00c9a7\',Math.max(.08,opacity));ctx.fillRect(left*h,topW*v,Math.max(2,right-left)*h,Math.max(1,bottomW-topW)*v);drawAdvLine(ctx,{x:left,y:yEntry},{x:right,y:yEntry},\'#d9e5f2\',1,2,h,v);drawAdvLine(ctx,{x:left,y:yStop},{x:right,y:yStop},\'#f05260\',width,0,h,v);drawAdvLine(ctx,{x:left,y:yTarget},{x:right,y:yTarget},\'#00c9a7\',width,0,h,v);ctx.font=`${11*v}px Segoe UI`;ctx.fillStyle=\'#f05260\';ctx.fillText(\'SL\',Math.min(W-24,right+5)*h,yStop*v-4*v);ctx.fillStyle=\'#d9e5f2\';ctx.fillText(\'ENTRY\',Math.min(W-48,right+5)*h,yEntry*v-4*v);ctx.fillStyle=\'#00c9a7\';ctx.fillText(`TP · ${Number(obj.rr||2).toFixed(1)}R`,Math.min(W-64,right+5)*h,yTarget*v-4*v);handles([a,b,{x:b.x,y:yTarget}]);ctx.restore();return;}\n}\nconst advancedPrimitive={\n attached(p){this.update=p.requestUpdate;},\n detached(){this.update=()=>{};},\n paneViews(){return [{\n  zOrder(){return \'top\';},\n  renderer(){return {draw(target){target.useBitmapCoordinateSpace(scope=>{const ctx=scope.context,h=scope.horizontalPixelRatio,v=scope.verticalPixelRatio,W=scope.bitmapSize.width/h,H=scope.bitmapSize.height/v;ctx.save();if(!hideAllDrawings){for(const obj of manual){if([\'rectangle\',\'ellipse\',\'triangle\',\'path\',\'channel\',\'pitchfork\',\'fibExt\',\'brush\',\'arrow\',\'long\',\'short\'].includes(obj.type))drawAdvancedObject(ctx,obj,h,v,W,H);}}if(advancedDraft){const pts=advancedDraft.points||[];if(advancedDraft.type===\'path\'){const previewPts=pts.concat(advancedDraft.preview?[advancedDraft.preview]:[]);if(previewPts.length>1){const temp={type:\'path\',points:previewPts,color:\'#79b8ff\',width:1,style:1};drawAdvancedObject(ctx,temp,h,v,W,H);}}else if(advancedDraft.preview){let preview;if([\'channel\',\'fibExt\',\'triangle\',\'pitchfork\'].includes(advancedDraft.type)&&pts.length===2)preview=advMakeThreePoint(advancedDraft.type,pts[0],pts[1],advancedDraft.preview);else if(pts.length===1)preview=advMakeTwoPoint(advancedDraft.type,pts[0],advancedDraft.preview);if(preview){preview.color=\'#79b8ff\';preview.fillOpacity=5;drawAdvancedObject(ctx,preview,h,v,W,H);}}}ctx.restore();});}};}\n }];}\n};\n// attach the new renderer and ensure redraw refreshes both drawing layers.\ncandles.attachPrimitive(advancedPrimitive);\nconst baseRedraw=redraw;redraw=function(){primitive.update();advancedPrimitive.update();};\nconst baseSetMode=setMode;\nsetMode=function(next){clearMagnetPreview(true);let target=next||\'\';if(target===mode&&!stayDrawingMode)target=\'\';mode=target;first=second=null;trendStart=trendPreview=null;advancedDraft=null;brushDrawing=false;brushObject=null;measuring=false;const activeTool=String(mode).startsWith(\'adv:\')?mode.slice(4):mode;document.querySelectorAll(\'[data-tool]\').forEach(b=>{const t=b.dataset.tool;const active=(t===activeTool)||(t===\'select\'&&!mode);b.classList.toggle(\'active\',active);});document.querySelectorAll(\'[data-menu]\').forEach(b=>{const group=b.dataset.menu;if(group===\'magnet\')return;const active=Array.from(document.querySelectorAll(`#menu-${group} [data-tool]`)).some(x=>x.dataset.tool===activeTool);b.classList.toggle(\'active\',active);});el.style.cursor=mode?\'crosshair\':\'\';redraw();};\nfunction closeToolMenus(){document.querySelectorAll(\'.tool-flyout\').forEach(m=>m.hidden=true);document.querySelectorAll(\'[data-menu]\').forEach(b=>b.setAttribute(\'aria-expanded\',\'false\'));}\ndocument.querySelectorAll(\'[data-menu]\').forEach(btn=>btn.addEventListener(\'click\',e=>{e.stopPropagation();const menu=document.getElementById(\'menu-\'+btn.dataset.menu);const open=menu.hidden;closeToolMenus();menu.hidden=!open;btn.setAttribute(\'aria-expanded\',String(open));if(open){const r=btn.getBoundingClientRect();if(btn.dataset.menu===\'magnet\'){const width=menu.offsetWidth,height=menu.offsetHeight;menu.style.left=Math.max(8,Math.min(window.innerWidth-width-8,r.right+8))+\'px\';menu.style.top=Math.max(8,Math.min(window.innerHeight-height-8,r.top))+\'px\';}else{menu.style.left=Math.min(window.innerWidth-230,r.right+8)+\'px\';menu.style.top=Math.max(8,Math.min(window.innerHeight-180,r.top))+\'px\';}}}));\ndocument.addEventListener(\'pointerdown\',e=>{if(!e.target.closest(\'#tools\'))closeToolMenus();});\ndocument.querySelectorAll(\'[data-tool]\').forEach(btn=>{btn.onclick=null;btn.addEventListener(\'click\',e=>{e.preventDefault();e.stopPropagation();const id=btn.dataset.tool;closeToolMenus();if(id===\'select\')setMode(\'\');else if([\'channel\',\'rectangle\',\'ellipse\',\'fibExt\',\'brush\',\'arrow\',\'long\',\'short\',\'triangle\',\'pitchfork\',\'path\'].includes(id))setMode(\'adv:\'+id);else setMode(id);});});\n\n// Advanced drawing hit testing.\nfunction advSegmentDistance(p,a,b){if(!a||!b)return Infinity;const dx=b.x-a.x,dy=b.y-a.y,l=dx*dx+dy*dy;if(!l)return Math.hypot(p.x-a.x,p.y-a.y);const t=Math.max(0,Math.min(1,((p.x-a.x)*dx+(p.y-a.y)*dy)/l));return Math.hypot(p.x-(a.x+t*dx),p.y-(a.y+t*dy));}\nfunction pointInTriangle(p,a,b,c){const sign=(p1,p2,p3)=>(p1.x-p3.x)*(p2.y-p3.y)-(p2.x-p3.x)*(p1.y-p3.y);const d1=sign(p,a,b),d2=sign(p,b,c),d3=sign(p,c,a);return !((d1<0||d2<0||d3<0)&&(d1>0||d2>0||d3>0));}\nfunction pitchforkLines(o,W){const a=coordPoint({time:o.anchor,price:o.price}),b=o.end?coordPoint(o.end):null,c=o.pointC?coordPoint(o.pointC):null;if(!a||!b||!c)return null;const ib=indexAtTime(o.end.time),ic=indexAtTime(o.pointC.time);if(ib===null||ic===null)return null;const mid=coordPoint({time:timeAtIndex((ib+ic)/2),price:(o.end.price+o.pointC.price)/2});if(!mid)return null;const slope=(mid.y-a.y)/(mid.x-a.x||1),endAt=p=>({x:W,y:p.y+slope*(W-p.x)});return [[a,endAt(a)],[b,endAt(b)],[c,endAt(c)]];}\nfunction advHit(p){\n for(let i=manual.length-1;i>=0;i--){const o=manual[i];if(o.hidden)continue;const type=o.type;if(![\'rectangle\',\'ellipse\',\'triangle\',\'path\',\'channel\',\'pitchfork\',\'fibExt\',\'brush\',\'arrow\',\'long\',\'short\'].includes(type))continue;const a=coordPoint({time:o.anchor,price:o.price}),b=o.end?coordPoint(o.end):null;\n  if(type===\'brush\'||type===\'path\'){const pts=(o.points||[]).map(coordPoint).filter(Boolean);for(let j=1;j<pts.length;j++)if(advSegmentDistance(p,pts[j-1],pts[j])<9)return i;}\n  else if(type===\'triangle\'&&a&&b&&o.pointC){const c=coordPoint(o.pointC);if(c&&(pointInTriangle(p,a,b,c)||advSegmentDistance(p,a,b)<9||advSegmentDistance(p,b,c)<9||advSegmentDistance(p,c,a)<9))return i;}\n  else if(type===\'rectangle\'&&a&&b){const l=Math.min(a.x,b.x),r=Math.max(a.x,b.x),t=Math.min(a.y,b.y),bt=Math.max(a.y,b.y);if(p.x>=l-8&&p.x<=r+8&&p.y>=t-8&&p.y<=bt+8)return i;}\n  else if(type===\'ellipse\'&&a&&b){const cx=(a.x+b.x)/2,cy=(a.y+b.y)/2,rx=Math.max(2,Math.abs(b.x-a.x)/2),ry=Math.max(2,Math.abs(b.y-a.y)/2),v=((p.x-cx)**2)/(rx*rx)+((p.y-cy)**2)/(ry*ry);if(v<=1.12)return i;}\n  else if(type===\'arrow\'&&a&&b&&advSegmentDistance(p,a,b)<10)return i;\n  else if(type===\'channel\'&&a&&b){const c1={x:a.x,y:candles.priceToCoordinate(o.price+(o.offsetPrice||0))},c2={x:b.x,y:candles.priceToCoordinate(o.end.price+(o.offsetPrice||0))};if(advSegmentDistance(p,a,b)<10||advSegmentDistance(p,c1,c2)<10)return i;}\n  else if(type===\'pitchfork\'){const lines=pitchforkLines(o,el.clientWidth);if(lines&&lines.some(([u,v])=>advSegmentDistance(p,u,v)<10))return i;}\n  else if(type===\'fibExt\'&&a&&b&&o.pointC){const c=coordPoint(o.pointC),imp=o.end.price-o.price;if(c){for(const lv of [0,.618,1,1.272,1.618,2,2.618]){const y=candles.priceToCoordinate(o.pointC.price+imp*lv);if(y!==null&&p.x>=c.x-8&&Math.abs(p.y-y)<8)return i;}}}\n  else if((type===\'long\'||type===\'short\')&&a&&b){const yt=candles.priceToCoordinate(o.targetPrice),l=Math.min(a.x,b.x)-8,r=Math.max(a.x,b.x)+8;if(yt!==null&&p.x>=l&&p.x<=r&&p.y>=Math.min(a.y,b.y,yt)-8&&p.y<=Math.max(a.y,b.y,yt)+8)return i;}\n }\n return -1;\n}\nfunction advHandle(o,p){const a=coordPoint({time:o.anchor,price:o.price}),b=o.end?coordPoint(o.end):null;if(!a)return \'move\';if(o.type===\'path\'){const pts=(o.points||[]).map(coordPoint);for(let i=0;i<pts.length;i++)if(pts[i]&&Math.hypot(p.x-pts[i].x,p.y-pts[i].y)<11)return \'vertex:\'+i;}if((o.type===\'rectangle\'||o.type===\'ellipse\')&&b){const l=Math.min(a.x,b.x),r=Math.max(a.x,b.x),t=Math.min(a.y,b.y),bt=Math.max(a.y,b.y);for(const q of [{id:\'corner:TL\',x:l,y:t},{id:\'corner:TR\',x:r,y:t},{id:\'corner:BL\',x:l,y:bt},{id:\'corner:BR\',x:r,y:bt}])if(Math.hypot(p.x-q.x,p.y-q.y)<11)return q.id;}if(o.type===\'long\'||o.type===\'short\'){if(Math.hypot(p.x-a.x,p.y-a.y)<11)return \'entry\';if(b&&Math.hypot(p.x-b.x,p.y-b.y)<11)return \'stop\';if(b){const y=candles.priceToCoordinate(o.targetPrice);if(y!==null&&Math.hypot(p.x-b.x,p.y-y)<11)return \'target\';if(Math.abs(p.x-b.x)<10)return \'timeEnd\';}return \'move\';}\n if([\'fibExt\',\'triangle\',\'pitchfork\'].includes(o.type)&&o.pointC){const c=coordPoint(o.pointC);if(c&&Math.hypot(p.x-c.x,p.y-c.y)<11)return \'third\';}\n if(o.type===\'channel\'&&b){const c1={x:a.x,y:candles.priceToCoordinate(o.price+(o.offsetPrice||0))},c2={x:b.x,y:candles.priceToCoordinate(o.end.price+(o.offsetPrice||0))};if(advSegmentDistance(p,c1,c2)<10)return \'offset\';}\n if(b&&Math.hypot(p.x-a.x,p.y-a.y)<11)return \'start\';if(b&&Math.hypot(p.x-b.x,p.y-b.y)<11)return \'end\';return \'move\';}\nfunction beginAdvancedDrag(o,p){drag={advanced:true,r:o,part:advHandle(o,p),p,original:JSON.parse(JSON.stringify(o))};}\nfunction applyAdvancedDrag(p){const {r,part,original}=drag,di=p.index-drag.p.index,dp=p.price-drag.p.price,type=original.type;const movePoint=q=>({time:shiftedTime(q.time,di),price:q.price+dp});\n if(type===\'brush\'){r.points=original.points.map(movePoint);return;}\n if(type===\'path\'){if(part.startsWith(\'vertex:\')){const i=Number(part.split(\':\')[1]);r.points=original.points.map((q,j)=>j===i?{time:p.time,price:p.price}:q);}else{r.points=original.points.map(movePoint);}return;}\n if(part===\'move\'){r.anchor=shiftedTime(original.anchor,di);r.price=original.price+dp;if(original.end)r.end=movePoint(original.end);if(original.pointC)r.pointC=movePoint(original.pointC);if(Number.isFinite(original.targetPrice))r.targetPrice=original.targetPrice+dp;return;}\n if(part.startsWith(\'corner:\')&&original.end){const corner=part.split(\':\')[1],isLeft=corner.endsWith(\'L\'),isTop=corner.startsWith(\'T\'),anchorIsLeft=original.anchor<=original.end.time,anchorIsTop=original.price>=original.end.price; if(isLeft===anchorIsLeft)r.anchor=p.time;else r.end.time=p.time;if(isTop===anchorIsTop)r.price=p.price;else r.end.price=p.price;return;}\n if(part===\'start\'){r.anchor=p.time;r.price=p.price;if(type===\'long\'||type===\'short\')recalcPosition(r);return;}\n if(part===\'end\'){r.end={time:p.time,price:p.price};if(type===\'long\'||type===\'short\')recalcPosition(r);return;}\n if(part===\'third\'&&original.pointC){r.pointC={time:p.time,price:p.price};return;}\n if(part===\'offset\'&&type===\'channel\'){r.offsetPrice=(original.offsetPrice||0)+dp;return;}\n if(part===\'entry\'){r.price=p.price;recalcPosition(r);return;}\n if(part===\'stop\'){r.end.price=p.price;r.end.time=p.time;recalcPosition(r);return;}\n if(part===\'target\'){r.targetPrice=p.price;return;}\n if(part===\'timeEnd\'&&r.end){r.end.time=p.time;return;}\n}\nconst baseApplyDrag2=applyDrag;applyDrag=function(p){if(drag&&drag.advanced)applyAdvancedDrag(p);else baseApplyDrag2(p);};\nfunction finishAdvancedDrawing(){advancedDraft=null;brushDrawing=false;brushObject=null;if(!stayDrawingMode)setMode(\'\');else redraw();updateObjectTree();}\nfunction createAdvancedFromDraft(){if(!advancedDraft)return;const type=advancedDraft.type,pts=advancedDraft.points;let obj=null;if(type===\'path\'&&pts.length>=2)obj={type:\'path\',points:pts.map(p=>({time:p.time,price:p.price})),color:\'#e8b44d\',width:2,style:0,fillOpacity:0};else if([\'channel\',\'fibExt\',\'triangle\',\'pitchfork\'].includes(type)&&pts.length===3)obj=advMakeThreePoint(type,pts[0],pts[1],pts[2]);else if(pts.length===2)obj=advMakeTwoPoint(type,pts[0],pts[1]);if(obj){manual.push(obj);selected=obj;labels();save();finishAdvancedDrawing();}}\n// Existing pointer handler runs first; advanced modes deliberately use a namespaced mode\n// so legacy handlers don\'t consume the click or select an unrelated object.\nel.addEventListener(\'pointerdown\',e=>{\n if(e.button!==0)return;const p=point(e,true);if(!p)return;\n if(String(mode).startsWith(\'adv:\')){stop(e);const type=mode.slice(4);\n  if(type===\'brush\'){const obj={type:\'brush\',points:[{time:p.time,price:p.price}],color:\'#e8b44d\',width:2,style:0,fillOpacity:0};manual.push(obj);selected=obj;brushObject=obj;brushDrawing=true;try{el.setPointerCapture(e.pointerId);}catch(_){}redraw();return;}\n  const needThree=[\'channel\',\'fibExt\',\'triangle\',\'pitchfork\'].includes(type);\n  if(type===\'path\'){if(!advancedDraft)advancedDraft={type,points:[p],preview:p};else{advancedDraft.points.push(p);advancedDraft.preview=p;}redraw();return;}\n  if(!advancedDraft)advancedDraft={type,points:[p],preview:p};\n  else{advancedDraft.points.push(p);advancedDraft.preview=p;if(advancedDraft.points.length===(needThree?3:2)){createAdvancedFromDraft();return;}}\n  redraw();return;\n }\n if(mode===\'\'&&!drawingLocked&&!hideAllDrawings){const idx=advHit(p);if(idx>=0){stop(e);selected=manual[idx];beginAdvancedDrag(selected,p);updateObjectTree();try{el.setPointerCapture(e.pointerId);}catch(_){}redraw();}}\n},true);\nel.addEventListener(\'dblclick\',e=>{if(mode===\'adv:path\'&&advancedDraft&&advancedDraft.points.length>=2){stop(e);createAdvancedFromDraft();}},true);\nel.addEventListener(\'pointermove\',e=>{\n const p=point(e,true);if(!p)return;\n if(brushDrawing&&brushObject){const pts=brushObject.points,last=pts[pts.length-1],lastC=coordPoint(last),curC={x:p.x,y:p.y};if(pts.length<1500&&(!lastC||Math.hypot(curC.x-lastC.x,curC.y-lastC.y)>=2.5)){pts.push({time:p.time,price:p.price});redraw();}return;}\n if(advancedDraft){advancedDraft.preview=p;redraw();}\n},true);\nwindow.addEventListener(\'pointerup\',e=>{if(brushDrawing&&brushObject){brushDrawing=false;if(brushObject.points.length>1){save();selected=brushObject;}else{manual=manual.filter(x=>x!==brushObject);selected=null;}brushObject=null;finishAdvancedDrawing();}});\nwindow.addEventListener(\'pointercancel\',()=>{if(brushDrawing&&brushObject){brushDrawing=false;save();brushObject=null;finishAdvancedDrawing();}});\n\n// Live drawing magnet: capture the physical mouse before the chart consumes it.\n// A separate crosshair layer keeps the visible target identical to the placement point.\nconst magnetOverlay=document.createElement(\'div\');\nmagnetOverlay.id=\'magnetPreviewOverlay\';magnetOverlay.hidden=true;\nmagnetOverlay.style.cssText=\'position:absolute;inset:0;z-index:12;pointer-events:none;overflow:hidden;\';\nconst magnetPart=css=>{const d=document.createElement(\'div\');d.style.cssText=\'position:absolute;pointer-events:none;\'+css;magnetOverlay.appendChild(d);return d;};\nconst magnetH=magnetPart(\'left:0;height:0;border-top:1px dashed #91a5bd;\');\nconst magnetV=magnetPart(\'top:0;width:0;border-left:1px dashed #91a5bd;\');\nconst magnetPreviewMarker=magnetPart(\'width:10px;height:10px;border:2px solid #8cc8ff;border-radius:50%;background:#0b1017;transform:translate(-50%,-50%);\');\nmagnetPreviewMarker.id=\'magnetPreviewMarker\';\nconst magnetLabelStyle=\'background:#44546a;color:#fff;font:12px Segoe UI,Arial;white-space:nowrap;line-height:20px;text-align:center;padding:0 4px;\';\nconst magnetPrice=magnetPart(magnetLabelStyle+\'transform:translateY(-50%);\');\nconst magnetTime=magnetPart(magnetLabelStyle+\'transform:translateX(-50%);\');\nel.appendChild(magnetOverlay);\nlet magnetPreviewFrame=0,magnetPreviewPointer=null,magnetPreviewActive=false,magnetNativeOptions=null;\n// Ruler uses the overlay throughout the plot, including extrapolated time slots.\nfunction rulerCrosshairActive(){return measuring||mode===\'measure\';}\nfunction canPreviewMagnet(){return Boolean(rulerCrosshairActive()||(mode&&mag));}\nfunction showNativeCrosshair(show){\n if(show){if(magnetNativeOptions){chart.applyOptions({crosshair:magnetNativeOptions});magnetNativeOptions=null;}return;}\n if(magnetNativeOptions)return;\n const c=chart.options().crosshair;\n magnetNativeOptions={vertLine:{visible:c.vertLine.visible,labelVisible:c.vertLine.labelVisible},horzLine:{visible:c.horzLine.visible,labelVisible:c.horzLine.labelVisible}};\n chart.applyOptions({crosshair:{vertLine:{visible:false,labelVisible:false},horzLine:{visible:false,labelVisible:false}}});\n}\nfunction hideMagnetTarget(resetCrosshair=false){\n magnetOverlay.hidden=true;el.classList.remove(\'magnet-snapped\');\n if(magnetPreviewActive&&resetCrosshair)chart.clearCrosshairPosition();\n magnetPreviewActive=false;showNativeCrosshair(true);\n}\nfunction clearMagnetPreview(resetCrosshair=false){\n if(magnetPreviewFrame){cancelAnimationFrame(magnetPreviewFrame);magnetPreviewFrame=0;}\n magnetPreviewPointer=null;hideMagnetTarget(resetCrosshair);\n}\nfunction drawMagnetTarget(){\n if(!canPreviewMagnet()||!magnetPreviewPointer){hideMagnetTarget(true);return null;}\n const ruler=rulerCrosshairActive(),p=point(magnetPreviewPointer,!measuring||measureWithMagnet),ts=chart.timeScale();\n const w=ts.width(),h=el.clientHeight-ts.height();\n if(!p||(!ruler&&!p.snapped)){hideMagnetTarget(false);return null;}\n // Unsnapped ruler follows the physical cursor even in the blank future/past area.\n // Snapped ruler and drawing tools use the exact OHLC target.\n const x=p.snapped?drawingX(p.time):p.x,y=p.snapped?candles.priceToCoordinate(p.price):p.y;\n if(!Number.isFinite(x)||!Number.isFinite(y)||x<0||x>=w||y<0||y>=h){hideMagnetTarget(false);return null;}\n showNativeCrosshair(false);magnetPreviewActive=true;\n magnetH.style.top=y+\'px\';magnetH.style.width=w+\'px\';magnetV.style.left=x+\'px\';magnetV.style.height=h+\'px\';\n magnetPreviewMarker.hidden=!p.snapped;magnetPreviewMarker.style.left=x+\'px\';magnetPreviewMarker.style.top=y+\'px\';\n magnetPrice.style.left=w+\'px\';magnetPrice.style.right=\'0\';magnetPrice.style.top=Math.max(10,Math.min(h-10,y))+\'px\';magnetPrice.textContent=p.price.toFixed(priceDigits);\n magnetTime.style.top=h+\'px\';magnetTime.textContent=chart.options().localization.timeFormatter(p.time);\n magnetOverlay.hidden=false;magnetTime.style.left=Math.max(magnetTime.offsetWidth/2,Math.min(w-magnetTime.offsetWidth/2,x))+\'px\';\n el.classList.add(\'magnet-snapped\');return p;\n}\nfunction renderMagnetPreview(){\n magnetPreviewFrame=0;const p=drawMagnetTarget();\n if(p&&p.snapped&&barMap.has(p.time)){chart.setCrosshairPosition(p.price,p.time,candles);}\n}\nfunction scheduleMagnetPreview(e){\n if(!canPreviewMagnet()||!el.contains(e.target)){if(magnetPreviewPointer||magnetPreviewActive||magnetPreviewFrame)clearMagnetPreview(true);return;}\n magnetPreviewPointer={clientX:e.clientX,clientY:e.clientY};\n // The overlay moves synchronously, including before the first drawing click.\n drawMagnetTarget();\n if(!magnetPreviewFrame)magnetPreviewFrame=requestAnimationFrame(renderMagnetPreview);\n}\n// Document capture runs even if a drawing handler stops the pointer event on the chart.\ndocument.addEventListener(\'pointermove\',scheduleMagnetPreview,true);\nel.addEventListener(\'pointerenter\',scheduleMagnetPreview,true);\nel.addEventListener(\'pointerleave\',()=>clearMagnetPreview(true));\nwindow.addEventListener(\'blur\',()=>clearMagnetPreview(true));\nwindow.addEventListener(\'pointercancel\',()=>clearMagnetPreview(true));\n// Runs after the existing ruler release handler: restore the ordinary cursor\n// for middle-button measurements, or keep the overlay in selected ruler mode.\nwindow.addEventListener(\'pointerup\',e=>{if(e.button===1||(e.button===0&&mode===\'measure\')){if(canPreviewMagnet())scheduleMagnetPreview(e);else clearMagnetPreview(false);}});\n// Tool groups and drawing-state controls.\n// Magnet is a global preference, independent of the selected drawing tool.\nconst magnetTitles=[\'Магнит: выключен\',\'Магнит: слабый\',\'Магнит: сильный\'];\nconst magnetButton=document.getElementById(\'mag\'), magnetChoices=Array.from(document.querySelectorAll(\'[data-magnet]\')), magnetStatus=document.getElementById(\'magStatus\');\nwindow.setMagnetMode=function(value){\n if(!Number.isInteger(value)||value<0||value>2)return false;\n if(value!==mag)clearMagnetPreview(true);mag=value;magnetButton.dataset.magnetMode=String(value);magnetButton.title=magnetTitles[value]+\' — выбрать режим\';magnetButton.setAttribute(\'aria-label\',magnetButton.title);magnetButton.classList.toggle(\'active\',value!==0);\n const icon=magnetChoices[value].querySelector(\'svg\').cloneNode(true);magnetButton.querySelector(\'svg\').replaceWith(icon);document.getElementById(\'magBadge\').textContent=[\'×\',\'1\',\'2\'][value];\n magnetChoices.forEach((b,i)=>{b.classList.toggle(\'active\',i===value);b.setAttribute(\'aria-pressed\',String(i===value));});return true;\n};\nlet magnetSaving=false;\nmagnetChoices.forEach(b=>b.addEventListener(\'click\',async e=>{\n e.preventDefault();e.stopPropagation();if(magnetSaving)return;const value=Number(b.dataset.magnet);magnetStatus.textContent=\'\';\n if(value===mag){closeToolMenus();return;}\n const previous=mag;magnetSaving=true;magnetChoices.forEach(x=>x.disabled=true);window.setMagnetMode(value);\n try{if(!window.pywebview?.api)throw new Error(\'Bridge unavailable\');await window.pywebview.api.save_magnet_mode(value);closeToolMenus();}\n catch(err){window.setMagnetMode(previous);magnetStatus.textContent=\'Не удалось сохранить режим. Повтори попытку.\';}\n finally{magnetSaving=false;magnetChoices.forEach(x=>x.disabled=false);}\n}));\nwindow.setMagnetMode(mag);\ndocument.getElementById(\'stay\').onclick=()=>{stayDrawingMode=!stayDrawingMode;document.getElementById(\'stay\').classList.toggle(\'active\',stayDrawingMode);document.getElementById(\'stay\').title=stayDrawingMode?\'Режим рисования остаётся активным\':\'Оставаться в режиме рисования\';};\ndocument.getElementById(\'lock\').onclick=()=>{drawingLocked=!drawingLocked;const b=document.getElementById(\'lock\');b.classList.toggle(\'active\',drawingLocked);b.title=drawingLocked?\'Рисунки заблокированы\':\'Заблокировать рисунки\';};\ndocument.getElementById(\'hide\').onclick=()=>{hideAllDrawings=!hideAllDrawings;const b=document.getElementById(\'hide\');b.classList.toggle(\'active\',hideAllDrawings);b.title=hideAllDrawings?\'Показать рисунки\':\'Скрыть рисунки\';labels();redraw();};\ndocument.getElementById(\'objects\').onclick=()=>{const p=document.getElementById(\'objectTree\');p.hidden=!p.hidden;updateObjectTree();};\ndocument.getElementById(\'objectTreeClose\').onclick=()=>document.getElementById(\'objectTree\').hidden=true;\ndocument.getElementById(\'undo\').onclick=undoDrawing;document.getElementById(\'redo\').onclick=redoDrawing;\ndocument.getElementById(\'deleteSelected\').onclick=()=>{if(!selected)return;manual=manual.filter(x=>x!==selected);selected=null;labels();save();redraw();};\ndocument.getElementById(\'clear\').onclick=()=>{if(manual.length&&confirm(\'Удалить все объекты рисования этого инструмента?\')){manual=[];selected=null;labels();save();redraw();}};\ndocument.getElementById(\'style\').onclick=()=>{if(!selected){alert(\'Сначала выбери объект на графике или в дереве объектов\');return;}document.getElementById(\'objColor\').value=/^#[0-9a-f]{6}$/i.test(selected.color||\'\')?selected.color:\'#e8b44d\';document.getElementById(\'objWidth\').value=String(selected.width||2);document.getElementById(\'objLineStyle\').value=String(selected.style||0);document.getElementById(\'objFill\').value=String(selected.fillOpacity??10);document.getElementById(\'objText\').value=selected.text||\'\';document.getElementById(\'objRR\').value=String(selected.rr||2);document.getElementById(\'objRR\').disabled=![\'long\',\'short\'].includes(objectType(selected));document.getElementById(\'objectStyle\').hidden=false;};\ndocument.getElementById(\'objCancel\').onclick=()=>document.getElementById(\'objectStyle\').hidden=true;\ndocument.getElementById(\'objApply\').onclick=()=>{if(!selected)return;selected.color=document.getElementById(\'objColor\').value;selected.width=Number(document.getElementById(\'objWidth\').value)||1;selected.style=Number(document.getElementById(\'objLineStyle\').value)||0;selected.fillOpacity=Number(document.getElementById(\'objFill\').value)||0;if(objectType(selected)===\'text\'){const t=document.getElementById(\'objText\').value.trim();if(t)selected.text=t.slice(0,120);}if([\'long\',\'short\'].includes(objectType(selected))){selected.rr=Math.max(.5,Math.min(10,Number(document.getElementById(\'objRR\').value)||2));recalcPosition(selected);}document.getElementById(\'objectStyle\').hidden=true;labels();save();redraw();};\ndocument.getElementById(\'chartGear\').onclick=()=>{const panel=document.getElementById(\'chartSettings\');panel.hidden=!panel.hidden;};\nfunction resetHistory(){undoStack=[];redoStack=[];historyCurrent=JSON.stringify(manual);updateObjectTree();}\n// Keep per-symbol object state, but start a clean undo history after switching symbols.\nconst oldRestore=restore;restore=function(){const value=oldRestore();return value;};\nwindow.addEventListener(\'keydown\',e=>{if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()===\'z\'){e.preventDefault();undoDrawing();}else if((e.ctrlKey||e.metaKey)&&(e.key.toLowerCase()===\'y\'||e.shiftKey&&e.key.toLowerCase()===\'z\')){e.preventDefault();redoDrawing();}else if(e.key===\'Enter\'&&advancedDraft?.type===\'path\'){e.preventDefault();if(advancedDraft.points.length>=2)createAdvancedFromDraft();else{advancedDraft=null;redraw();}}else if(e.key===\'Escape\'){advancedDraft=null;brushDrawing=false;brushObject=null;closeToolMenus();redraw();}else if(e.key===\'Delete\'&&selected){manual=manual.filter(x=>x!==selected);selected=null;labels();save();redraw();}},true);\nupdateObjectTree();\n}\n\n</script></body></html>'
def _read_magnet_mode(path):
    try:
        value=json.loads(path.read_text(encoding='utf-8'))
        if type(value) is int and value in (0,1,2): return value
    except (OSError,ValueError): pass
    return 0


def _write_magnet_mode(path, value):
    # All chart helper processes share one setting. Atomic replacement avoids
    # partial JSON reads and unique temp files avoid collisions across helpers.
    import tempfile
    if type(value) is not int or value not in (0,1,2): raise ValueError('Invalid magnet mode')
    path.parent.mkdir(parents=True,exist_ok=True)
    temp=None
    try:
        with tempfile.NamedTemporaryFile(mode='w',encoding='utf-8',dir=path.parent,prefix='magnet_',suffix='.tmp',delete=False) as f:
            temp=Path(f.name); json.dump(value,f)
        for attempt in range(5):
            try: temp.replace(path); return True
            except PermissionError:
                if attempt==4: raise
                time.sleep(.025*(attempt+1))
    finally:
        if temp is not None:
            try: temp.unlink(missing_ok=True)
            except OSError: pass


def tv_helper(folder,title,parent,market="stocks"):
    import webview
    folder=Path(folder)
    html=folder/'chart.html'; html.write_text( TV_HTML if market=='stocks' else TV_HTML.replace('<body>','<body class="crypto">').replace("+' ET'","+' UTC'").replace('Date.now()-lastHistory>2500','Date.now()-lastHistory>600').replace("x.close>=x.open?prefs.up:prefs.down","x.volumeColor||(x.close>=x.open?prefs.up:prefs.down)"),encoding='utf-8')
    if market=='crypto':
        html.write_text(html.read_text(encoding='utf-8').replace('window.applyData=d=>',"window.applyLiveBar=d=>{const x=d.bar;if(JSON.stringify(d.key)!==key||!sessionBars.length||sessionBars[sessionBars.length-1].time!==x.time)return false;updating=true;try{sessionBars[sessionBars.length-1]=x;barMap.set(x.time,x);updatePrecision([x]);candles.update({time:x.time,open:x.open,high:x.high,low:x.low,close:x.close});volume.update({time:x.time,value:x.volume,color:x.volumeColor||(x.close>=x.open?prefs.up:prefs.down)});if(lines.length)lines[lines.length-1].applyOptions({price:x.close,color:x.close>=x.open?prefs.up:prefs.down});old='';levelSignature='';if(wheelPriceRange&&chart.priceScale('right').options().autoScale)refreshWheelScale();primitive.update();return true;}finally{updating=false;}};"+'window.applyData=d=>',1),encoding='utf-8')
    store=APP_DATA_DIR/'us_tv_rays.json'
    try: saved=json.loads(store.read_text(encoding='utf-8'))
    except (OSError,ValueError): saved={}
    if market=='crypto':
        store=store.with_name('crypto_tv_rays.json')
        saved={}
        for f in store.parent.glob('crypto_ray_*.json'):
            try:
                k,v=json.loads(f.read_text(encoding='utf-8')); saved[k]=v
            except (OSError,ValueError):pass
    settings_store=store.with_name("crypto_tv_chart_settings.json" if market=='crypto' else "us_tv_chart_settings.json")
    try: chart_settings=json.loads(settings_store.read_text(encoding="utf-8"))
    except (OSError,ValueError): chart_settings={}
    if market=='stocks':
        try: crypto_style=json.loads(settings_store.with_name('crypto_tv_chart_settings.json').read_text(encoding='utf-8'))
        except (OSError,ValueError): crypto_style={}
        for field,default in {'up':'#00c9a7','down':'#f05260','bg':'#0b1017','vol':21}.items():
            chart_settings[field]=crypto_style.get(field,default)
    magnet_store=store.with_name('chart_magnet_mode.json')
    class RayAPI:
        def save_magnet_mode(self,value):
            return _write_magnet_mode(magnet_store,value)
        def toggle_fullscreen(self):
            (folder/'fullscreen').touch(); return True
        def request_history(self,key):
            wanted=json.loads(key)
            if not isinstance(wanted,list) or len(wanted)!=2: return False
            tmp=folder/"history.tmp"; tmp.write_text(json.dumps(wanted),encoding="utf-8"); tmp.replace(folder/"history.json")
            return True
        def save_chart_settings(self,raw):
            data=json.loads(raw)
            if not isinstance(data,dict): raise ValueError("Invalid settings")
            settings_store.parent.mkdir(parents=True,exist_ok=True)
            tmp=settings_store.with_suffix(".tmp"); tmp.write_text(json.dumps(data),encoding="utf-8"); tmp.replace(settings_store)
            return True
        def save_rays(self,symbol,raw):
            json.loads(raw)
            saved[symbol]=raw
            if market=='crypto':
                import hashlib, tempfile
                store.parent.mkdir(parents=True,exist_ok=True)
                target=store.parent/('crypto_ray_'+hashlib.sha256(symbol.encode()).hexdigest()+'.json')
                with tempfile.NamedTemporaryFile(mode='w',encoding='utf-8',dir=store.parent,delete=False) as f:
                    json.dump([symbol,raw],f); name=f.name
                Path(name).replace(target); return True
            store.parent.mkdir(parents=True,exist_ok=True)
            tmp=store.with_suffix('.tmp'); tmp.write_text(json.dumps(saved),encoding='utf-8'); tmp.replace(store)
            return True
    js="""window.fullscreenKey='KeyV'; window.addEventListener('keydown',e=>{if(e.repeat||e.ctrlKey||e.altKey||e.metaKey||e.shiftKey||e.target.closest?.('input,textarea,select,button,[contenteditable=true]'))return;if(e.code===window.fullscreenKey){e.preventDefault();e.stopImmediatePropagation();}},true);"""
    html.write_text(html.read_text(encoding='utf-8').replace('</head>','<script>'+js+'</script></head>'),encoding='utf-8')
    w=webview.create_window(title,html.as_uri(),width=800,height=500,hidden=True,js_api=RayAPI())
    def loop():
        try:
            if not w.events.loaded.wait(35): raise RuntimeError('Таймаут загрузки графика')
            if not w.evaluate_js("typeof window.applyData === 'function'"): raise RuntimeError('Не загрузилась библиотека Lightweight Charts')
            w.evaluate_js('window.savedRays='+json.dumps(saved)); w.evaluate_js('window.restoreChartSettings('+json.dumps(chart_settings)+')'); w.evaluate_js('window.setMagnetMode('+str(_read_magnet_mode(magnet_store))+')'); (folder/'ready').touch(); old=''; last_key=None; data_stamp=None; hotkey_stamp=None; live_stamp=None; applied_base=None
            data_path=folder/'data.json'; hotkey_path=APP_DATA_DIR/'fullscreen_key.json'
            magnet_stamp=object(); next_magnet_check=0
            while True:
                try:
                    if time.monotonic()>=next_magnet_check:
                        next_magnet_check=time.monotonic()+.5
                        try:
                            st=magnet_store.stat(); current_magnet_stamp=(st.st_mtime_ns,st.st_size)
                        except FileNotFoundError: current_magnet_stamp=None
                        except OSError: current_magnet_stamp=magnet_stamp
                        if current_magnet_stamp!=magnet_stamp:
                            value=_read_magnet_mode(magnet_store)
                            w.evaluate_js('window.setMagnetMode('+str(value)+')'); magnet_stamp=current_magnet_stamp
                    try:
                        st=hotkey_path.stat(); stamp=(st.st_mtime_ns,st.st_size)
                        if stamp!=hotkey_stamp:
                            hotkey=json.loads(hotkey_path.read_text(encoding='utf-8')); hotkey_stamp=stamp
                        else: hotkey=last_key
                    except (OSError,ValueError): hotkey='KeyV'; hotkey_stamp=None
                    if hotkey!=last_key:w.evaluate_js('window.fullscreenKey='+json.dumps(hotkey));last_key=hotkey
                    if (folder/'reset').exists():
                        (folder/'reset').unlink(); w.evaluate_js('chart.timeScale().fitContent()')
                    st=data_path.stat(); stamp=(st.st_mtime_ns,st.st_size)
                    if stamp!=data_stamp:
                        raw=data_path.read_text(encoding='utf-8')
                        if raw!=old:
                            started=time.perf_counter(); w.evaluate_js('window.applyData('+raw+')'); old=raw
                            if market=='crypto' and time.monotonic()-getattr(loop,'perf_last',0)>5:
                                loop.perf_last=time.monotonic(); crypto_perf('Chart JS apply',started,f'bytes={len(raw)}')
                        data_stamp=stamp
                        if market=='crypto':applied_base=json.loads(raw).get('base'); live_stamp=None
                    if market=='crypto':
                        live_path=folder/'live.json'
                        if live_path.exists():
                            st=live_path.stat(); stamp=(st.st_mtime_ns,st.st_size)
                            if stamp!=live_stamp:
                                raw_live=live_path.read_text(encoding='utf-8'); packet=json.loads(raw_live)
                                if packet.get('base')==applied_base:
                                    w.evaluate_js('window.applyLiveBar('+raw_live+')'); live_stamp=stamp
                except (FileNotFoundError, PermissionError): pass
                time.sleep(.25)
        except Exception as exc:
            (folder/'error').write_text(str(exc),encoding='utf-8')
    webview.start(loop,gui='edgechromium')


# Local, theme-independent controls for the US chart toolbar.
# Canvas drawing avoids the native square Windows check/radio indicators.
def _us_round_rect(canvas, x1, y1, x2, y2, radius=5, **kw):
    r=radius
    return canvas.create_polygon(x1+r,y1,x2-r,y1,x2,y1,x2,y1+r,
        x2,y2-r,x2,y2,x2-r,y2,x1+r,y2,x1,y2,x1,y2-r,x1,y1+r,x1,y1,
        smooth=True,splinesteps=16,**kw)


class USControl(tk.Canvas):
    def __init__(self,parent,text='',width=40,height=32,command=None,variable=None,
                 value=None,kind='button'):
        super().__init__(parent,width=width,height=height,bg=parent.cget('bg'),
                         highlightthickness=0,bd=0,takefocus=1,cursor='hand2')
        self._text=text; self._command=command; self._var=variable
        self._value=value; self._kind=kind; self._hover=False; self._pressed=False
        self._focused=False; self._trace=None
        if variable is not None: self._trace=variable.trace_add('write',self._paint)
        self.bind('<Configure>',self._paint,add='+')
        self.bind('<Enter>',lambda e:self._set_hover(True),add='+')
        self.bind('<Leave>',lambda e:self._set_hover(False),add='+')
        self.bind('<FocusIn>',lambda e:self._set_focus(True),add='+')
        self.bind('<FocusOut>',lambda e:self._set_focus(False),add='+')
        self.bind('<ButtonPress-1>',self._press,add='+')
        self.bind('<ButtonRelease-1>',self._release,add='+')
        self.bind('<space>',self._key,add='+'); self.bind('<Return>',self._key,add='+')
        self.bind('<Destroy>',self._cleanup,add='+')
        self._paint()

    def _cleanup(self,event):
        if event.widget is self and self._trace is not None:
            try: self._var.trace_remove('write',self._trace)
            except tk.TclError: pass
            self._trace=None

    def _set_hover(self,value):
        self._hover=value; self._paint()

    def _set_focus(self,value):
        self._focused=value; self._paint()

    def _press(self,event):
        self.focus_set(); self._pressed=True; self._paint()

    def _release(self,event):
        pressed=self._pressed; self._pressed=False; self._paint()
        if pressed and 0<=event.x<self.winfo_width() and 0<=event.y<self.winfo_height(): self.invoke()

    def _key(self,event):
        self.invoke(); return 'break'

    def invoke(self):
        if self._kind=='layout': self._var.set(self._value)
        elif self._kind=='toggle': self._var.set(not self._var.get())
        if self._command is not None: return self._command()

    def set_text(self,text):
        self._text=text; self._paint()

    def _paint(self,*_):
        self.delete('all')
        w=max(self.winfo_width(),int(self.cget('width'))); h=max(self.winfo_height(),int(self.cget('height')))
        active=self._kind=='layout' and self._var.get()==self._value
        checked=self._kind=='toggle' and bool(self._var.get())
        bg='#244c83' if active else '#172433' if self._kind=='dropdown' else '#1b2837'
        if self._hover and not active: bg='#253d55'
        if self._pressed: bg='#34495f' if not active else '#2d619f'
        if self._kind=='toggle' and not self._hover and not self._pressed: bg=self.cget('bg')
        outline='#568bd1' if self._focused else '#315b91' if active else '#263545' if self._kind!='toggle' else bg
        _us_round_rect(self,1,1,w-1,h-1,5,fill=bg,outline=outline,width=1)
        fg='#9bcdf5' if active else FG
        if self._kind=='toggle':
            x=4; y=(h-14)/2
            _us_round_rect(self,x,y,x+14,y+14,3,fill='#143b38' if checked else '#172433',outline=UP if checked else '#64788c')
            if checked: self.create_line(x+3,y+7,x+6,y+10,x+11,y+4,fill=UP,width=2,capstyle='round',joinstyle='round')
            self.create_text(x+21,h/2,text=self._text,anchor='w',fill=FG,font=('Segoe UI',9))
        elif self._kind=='dropdown':
            self.create_text(10,h/2,text=self._var.get(),anchor='w',fill=FG,font=('Segoe UI',10))
            self.create_line(w-17,h/2-2,w-13,h/2+2,w-9,h/2-2,fill='#a9bed5',width=1.5,joinstyle='round')
        elif self._kind in ('refresh','refresh_text'):
            cx=17 if self._kind=='refresh_text' else w/2; cy=h/2
            self.create_arc(cx-7,cy-7,cx+7,cy+7,start=35,extent=295,style='arc',outline='#a9bed5',width=1.7)
            self.create_line(cx+7,cy-7,cx+7,cy-1,cx+1,cy-1,fill='#a9bed5',width=1.7,joinstyle='round')
            if self._kind=='refresh_text': self.create_text(31,h/2,text=self._text,anchor='w',fill=FG,font=('Segoe UI',9))
        elif self._kind in ('settings','fullscreen'):
            cx=w/2; cy=h/2; color='#a9bed5'
            if self._kind=='settings':
                # Gear outline drawn locally; no dependency on symbol fonts.
                points=[]
                for i in range(32):
                    angle=math.pi*2*i/32
                    radius=9 if i%4 in (1,2) else 7
                    points.extend((cx+radius*math.cos(angle),cy+radius*math.sin(angle)))
                self.create_polygon(*points,fill='',outline=color,width=1.5)
                self.create_oval(cx-3,cy-3,cx+3,cy+3,outline=color,width=1.5)
            else:
                for dx in (-1,1):
                    for dy in (-1,1):
                        self.create_line(cx+dx*3,cy+dy*8,cx+dx*8,cy+dy*8,cx+dx*8,cy+dy*3,fill=color,width=1.6,joinstyle='round',capstyle='round')
        elif self._kind=='clear':
            cx=w/2; cy=h/2; color='#a9bed5'
            self.create_line(cx-8,cy-6,cx+8,cy-6,fill=color,width=1.5)
            self.create_line(cx-3,cy-6,cx-3,cy-9,cx+3,cy-9,cx+3,cy-6,fill=color,width=1.5)
            self.create_line(cx-6,cy-4,cx-5,cy+8,cx+5,cy+8,cx+6,cy-4,fill=color,width=1.5,joinstyle='round')
            for dx in (-2,2): self.create_line(cx+dx,cy-3,cx+dx,cy+5,fill=color,width=1)
        else:
            self.create_text(w/2,h/2,text=self._text,fill=fg,font=('Segoe UI',10,'bold' if active else 'normal'))


def _us_symbol_field(parent,variable,width=92,height=32):
    surface=tk.Canvas(parent,width=width,height=height,bg=parent.cget('bg'),highlightthickness=0,bd=0)
    entry=tk.Entry(surface,textvariable=variable,bg='#172433',fg=FG,insertbackground=FG,
                   selectbackground='#244c83',selectforeground=FG,relief='flat',bd=0,
                   highlightthickness=0,font=('Segoe UI',10))
    def paint(*_):
        surface.delete('field'); w=max(surface.winfo_width(),width); h=max(surface.winfo_height(),height)
        _us_round_rect(surface,1,1,w-1,h-1,5,fill='#172433',
                       outline='#568bd1' if entry.focus_get()==entry else '#263545',tags='field')
        surface.tag_lower('field')
    surface.create_window(9,height/2,window=entry,anchor='w',width=width-18)
    surface.bind('<Configure>',paint,add='+'); entry.bind('<FocusIn>',paint,add='+'); entry.bind('<FocusOut>',paint,add='+')
    surface.bind('<Button-1>',lambda e:entry.focus_set(),add='+'); paint()
    return surface,entry


def _us_dropdown(parent,variable,values,command,width=66,height=32):
    menu=tk.Menu(parent,tearoff=False,bg='#172433',fg=FG,activebackground='#244c83',
                 activeforeground=FG,relief='flat',bd=1,font=('Segoe UI',10))
    for value in values:
        menu.add_radiobutton(label=value,value=value,variable=variable,command=command)
    def show():
        try: menu.tk_popup(control.winfo_rootx(),control.winfo_rooty()+control.winfo_height())
        finally: menu.grab_release()
    control=USControl(parent,width=width,height=height,kind='dropdown',variable=variable,command=show)
    def step(delta):
        i=values.index(variable.get()) if variable.get() in values else 0
        variable.set(values[(i+delta)%len(values)]); command(); return 'break'
    control.bind('<Up>',lambda e:step(-1)); control.bind('<Down>',lambda e:step(1))
    return control


class USChartSlot:
    def __init__(self,app,parent,index):
        self.app=app; self.window=app.window; self.index=index
        self.container=tk.Frame(parent,bg=PANEL,highlightthickness=1,highlightbackground='#344456')
        self._build_us_chart(self.container)
    @property
    def current_market(self):return self.app.current_market
    def _manual_levels(self):return self.app._manual_levels()
    def _fullscreen_request(self,*args):return self.app._fullscreen_request(*args)
    def _fullscreen_resize(self,*args):return self.app._fullscreen_resize(*args)

    def _build_us_chart(self, parent):
        frame = tk.Frame(parent, bg=PANEL)
        frame.pack(fill='both', expand=True)
        self._us_chart_frame = frame
        self._usc_bar = tk.Frame(frame,bg=PANEL); self._usc_bar.pack(fill='x',padx=6,pady=(3,3))
        if self.index==0:
            self._usc_layout_group=self.app._us_layout_controls(self._usc_bar)
            self._usc_bar.bind('<Configure>',self.app._us_sync_toolbar,add='+')
        bar=tk.Frame(self._usc_bar,bg=PANEL); bar.pack(side='left'); self._usc_actions=bar
        self._usc_symbol = tk.StringVar(value='')
        self._usc_tf = tk.StringVar(value='5m')
        field,entry = _us_symbol_field(bar,self._usc_symbol)
        field.pack(side='left',padx=(0,5))
        entry.bind('<Return>',lambda e:self._load_us_chart())
        self.app.tooltip(entry,'Тикер акции · Enter для загрузки')
        timeframes=('1m','5m','15m','30m','1H','1D')
        menu=tk.Menu(bar,tearoff=False,bg='#172433',fg=FG,activebackground='#244c83',
                     activeforeground=FG,relief='flat',bd=1,font=('Segoe UI',10))
        def choose_tf(tf):
            self._usc_tf.set(tf); self._load_us_chart()
        for tf in timeframes:
            menu.add_radiobutton(label=tf,value=tf,variable=self._usc_tf,command=self._load_us_chart)
        def show_tf():
            try: menu.tk_popup(combo.winfo_rootx(),combo.winfo_rooty()+combo.winfo_height())
            finally: menu.grab_release()
        combo=USControl(bar,width=66,kind='dropdown',variable=self._usc_tf,command=show_tf)
        combo.pack(side='left',padx=(0,5))
        def move_tf(step):
            i=timeframes.index(self._usc_tf.get()); choose_tf(timeframes[(i+step)%len(timeframes)]); return 'break'
        combo.bind('<Up>',lambda e:move_tf(-1)); combo.bind('<Down>',lambda e:move_tf(1))
        self.app.tooltip(combo,'Таймфрейм графика')
        refresh_btn=USControl(bar,width=36,kind='refresh',command=self._load_us_chart)
        refresh_btn.pack(side='left',padx=(0,6))
        self.app.tooltip(refresh_btn,'Обновить историю графика')
        tk.Frame(bar,bg='#263342',width=1,height=20).pack(side='left',padx=(0,6))
        self._usc_session_levels={}
        self._usc_show_prev=tk.BooleanVar(value=True); self._usc_show_open=tk.BooleanVar(value=True)
        close_toggle=USControl(bar,text='Close',width=68,kind='toggle',variable=self._usc_show_prev,command=self._draw_us_chart)
        close_toggle.pack(side='left',padx=(0,2))
        self.app.tooltip(close_toggle,'Цена закрытия предыдущей основной сессии')
        open_toggle=USControl(bar,text='Open',width=68,kind='toggle',variable=self._usc_show_open,command=self._draw_us_chart)
        open_toggle.pack(side='left')
        self.app.tooltip(open_toggle,'Цена открытия основной сессии')
        self._usc_draw = tk.BooleanVar(value=False)
        self._usc_status = tk.Label(frame,bg=PANEL,fg=FG,text='Выбери тикер · уровень: ЛКМ · удалить: СКМ · колесо: масштаб',wraplength=550,justify='left'); self._usc_status.pack(fill='x')
        self._usc_canvas = tk.Frame(frame,bg=BG); self._usc_canvas.pack(fill='both',expand=True)
        self._usc_bars=[]; self._usc_count=60; self._usc_offset=0; self._usc_y_range=None; self._usc_drag=None; self._usc_visible=[]; self._usc_token=0; self._usc_loaded=None; self._usc_busy=False; self._usc_quote=None; self._usc_quote_busy=False; self._usc_quote_color=FG
        self._tv_enabled=tk.BooleanVar(value=True)
        self._tv_proc=None; self._tv_hwnd=None; self._tv_payload=None
        self._usc_cache={}; self._usc_history_end=set()
        self.window.after(500,self._tv_poll)
        def tick():
            if self.current_market=='stocks' and self._us_chart_frame.winfo_ismapped() and not self._usc_busy and self._usc_loaded:
                self._load_us_chart()
            self.window.after(30000,tick)
        self.window.after(30000,tick)
        def quote_tick():
            if self.current_market=='stocks' and self._us_chart_frame.winfo_ismapped(): self._refresh_us_chart_price()
            self.window.after(5000,quote_tick)
        self.window.after(1000,quote_tick)

    def _refresh_us_chart_price(self):
        if self._usc_quote_busy or not self._usc_loaded: return
        symbol=self._usc_loaded[0]
        self._usc_quote_busy=True
        def worker():
            price=None; phase=''; error=None; snap={}
            try:
                phase=us_session_clock()[1]
                snap=moomoo_us_snapshots([symbol]).get(symbol,{})
                key={'PRE-MARKET':'pre_price','AFTER-HOURS':'after_price'}.get(phase,'last_price')
                price=_moomoo_safe_float(snap.get(key))
                if price is None or price<=0: raise ValueError('Нет цены '+phase)
            except Exception as exc: error=str(exc)
            def done():
                self._usc_quote_busy=False
                if not self._usc_loaded or self._usc_loaded[0]!=symbol: return
                if snap:
                    self._usc_session_levels[symbol]=(_moomoo_safe_float(snap.get('prev_close_price')), _moomoo_safe_float(snap.get('open_price')) if phase!='PRE-MARKET' else None)
                if error:
                    self._usc_quote=None
                else:
                    old=self._usc_quote
                    if old is None or old[0]!=symbol: self._usc_quote_color=FG
                    elif price!=old[1]: self._usc_quote_color=UP if price>old[1] else DOWN
                    self._usc_quote=(symbol,price,phase)
                self._draw_us_chart()
            self.window.after(0,done)
        threading.Thread(target=worker,daemon=True).start()

    def _open_us_chart_row(self,event,tree):
        iid=event.widget.identify_row(event.y)
        if not iid: return
        values=tree.item(iid,'values')
        if not values: return
        self._usc_symbol.set(values[0]); self._load_us_chart()

    def _show_us_disk_cache(self, token, symbol, tf, cached):
        if token!=self._usc_token or not cached: return
        if self._usc_loaded not in (None,(symbol,tf)): return
        merged=merge_stock_bars(self._usc_bars if self._usc_loaded==(symbol,tf) else [],cached)
        self._usc_loaded=(symbol,tf); self._usc_bars=merged
        self._usc_cache[(symbol,tf)]=merged
        if len(self._usc_cache)>24: self._usc_cache.pop(next(iter(self._usc_cache)))
        self._usc_status.configure(text=f'{symbol} · {tf} · локальная история: {len(merged)} свечей · обновление Moomoo…')
        self._draw_us_chart()
        if self._tv_proc is not None: self._tv_send()

    def _load_us_chart(self, older=False):
        symbol=self._usc_symbol.get().strip().upper(); tf=self._usc_tf.get()
        if not re.fullmatch(r'[A-Z][A-Z0-9.\-]{0,9}',symbol): return
        if older and (self._usc_busy or self._usc_loaded!=(symbol,tf) or not self._usc_bars): return
        self._usc_token+=1; token=self._usc_token; self._usc_busy=True
        existing=list(self._usc_bars) if self._usc_loaded==(symbol,tf) else list(self._usc_cache.get((symbol,tf),[]))
        if older and existing and ((symbol,tf),existing[0][0]) in self._usc_history_end:
            self._usc_busy=False; return
        if self._usc_loaded!=(symbol,tf):
            self._usc_quote=None; self._usc_bars=[]; self._usc_loaded=None
            self._usc_offset=0; self._usc_y_range=None; self._usc_drag=None; self._draw_us_chart()
        if existing and self._usc_loaded!=(symbol,tf):
            self._usc_loaded=(symbol,tf); self._usc_bars=existing; self._draw_us_chart()
        self._usc_status.configure(text=f'{symbol} · {tf} · загрузка локальной истории / Moomoo…')

        def worker():
            ctx=None; bars=[]; error=None; existing_all=merge_stock_bars(existing); bars_merged=[]
            try:
                # Load the disk cache first. It survives application restarts and is
                # shown while the fresh Moomoo request is running in this worker.
                if older:
                    disk=stock_db_read((symbol,tf),_STOCK_CACHE_BATCH,before=existing_all[0][0] if existing_all else None)
                else:
                    disk=stock_db_read((symbol,tf),_STOCK_INITIAL_CACHE)
                cached_older=bool(older and disk)
                existing_all=merge_stock_bars(existing_all,disk)
                if existing_all and (existing_all!=existing):
                    self.window.after(0,lambda cached=existing_all:self._show_us_disk_cache(token,symbol,tf,cached))

                days={'1m':2,'5m':7,'15m':14,'30m':30,'1H':60,'1D':365}[tf]
                no_more_history=cached_older
                if older:
                    if not existing_all:
                        no_more_history=True
                    else:
                        first_stamp=existing_all[0][0]
                        if ((symbol,tf),first_stamp) in self._usc_history_end:
                            no_more_history=True
                        end=datetime.fromisoformat(first_stamp).date()-timedelta(days=1)
                else:
                    from zoneinfo import ZoneInfo
                    end=datetime.now(ZoneInfo('America/New_York')).date()

                if not no_more_history:
                    _require_opend()
                    from moomoo import OpenQuoteContext, RET_OK, KLType, AuType
                    ctx=OpenQuoteContext(host='127.0.0.1',port=11111)
                    kind=getattr(KLType,{'1m':'K_1M','5m':'K_5M','15m':'K_15M','30m':'K_30M','1H':'K_60M','1D':'K_DAY'}[tf])
                    start_date=end-timedelta(days=days)
                    ret,data,page=ctx.request_history_kline('US.'+symbol,start=str(start_date),end=str(end),ktype=kind,autype=AuType.NONE,max_count=1000,extended_time=(tf!='1D'))
                    if ret!=RET_OK: raise RuntimeError(str(data))
                    while True:
                        for _,r in data.iterrows():
                            vals=[_moomoo_safe_float(r.get(k)) for k in ('open','high','low','close','volume')]
                            if any(v is None for v in vals[:4]): continue
                            bars.append((str(r.get('time_key')), *vals[:4], vals[4] or 0))
                        if page is None: break
                        ret,data,page=ctx.request_history_kline('US.'+symbol,start=str(start_date),end=str(end),ktype=kind,autype=AuType.NONE,max_count=1000,extended_time=(tf!='1D'),page_req_key=page)
                        if ret!=RET_OK: raise RuntimeError(str(data))
                    bars=merge_stock_bars(bars)
                    if not bars and not older and not existing_all: raise RuntimeError('Нет свечей')

                bars_merged=merge_stock_bars(existing_all,bars)
                if bars_merged: stock_db_write((symbol,tf),bars_merged)
            except Exception as exc:
                error=str(exc)
            finally:
                if ctx is not None:
                    try: ctx.close()
                    except Exception: pass

            def done():
                if token!=self._usc_token: return
                self._usc_busy=False
                if error:
                    if existing_all:
                        self._usc_loaded=(symbol,tf); self._usc_bars=existing_all
                        self._usc_cache[(symbol,tf)]=existing_all
                        self._usc_status.configure(text=f'{symbol} · {tf} · локальная история ({len(existing_all)} свечей), обновление не удалось: {error[:120]}')
                        self._draw_us_chart()
                        if self._tv_proc is not None: self._tv_send()
                    else:
                        self._usc_status.configure(text=f'{symbol} · ошибка: {error[:180]}')
                    return
                if older and not bars and not cached_older and existing_all:
                    self._usc_history_end.add(((symbol,tf),existing_all[0][0]))
                if not bars_merged:
                    self._usc_status.configure(text=f'{symbol} · {tf} · нет свечей')
                    return
                self._usc_loaded=(symbol,tf); self._usc_bars=bars_merged
                self._usc_cache[(symbol,tf)]=bars_merged
                if len(self._usc_cache)>24: self._usc_cache.pop(next(iter(self._usc_cache)))
                self._usc_status.configure(text=f'{symbol} · {tf} · {len(bars_merged)} свечей · последняя {bars_merged[-1][0]} ET · VWAP ≈ HLC3 · PRE/POST (если доступны)')
                self._draw_us_chart()
                self._refresh_us_chart_price()
                if self._tv_proc is not None: self._tv_send()
            self.window.after(0,done)
        threading.Thread(target=worker,daemon=True).start()

    def _tv_toggle(self):
        self._tv_payload=None
        self._draw_us_chart()

    def _tv_poll(self):
        try:
            if os.name=='nt' and self._tv_enabled.get() and self.current_market=='stocks' and self._us_chart_frame.winfo_ismapped() and self._usc_bars and self._tv_proc is None:
                import tempfile
                self._tv_folder=Path(tempfile.mkdtemp(prefix='activity_tv_'))
                self._tv_title='ACTIVITY_TV_'+self._tv_folder.name
                args, env = _helper_command('--tv-helper',str(self._tv_folder),self._tv_title,str(os.getpid()))
                self._tv_proc=_start_helper(args,env=env,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
                self._tv_payload=None; self._draw_us_chart()
            if self._tv_proc is not None:
                u=ctypes.windll.user32; H=ctypes.wintypes.HWND
                u.FindWindowW.argtypes=[ctypes.c_wchar_p,ctypes.c_wchar_p]; u.FindWindowW.restype=H
                u.ShowWindow.argtypes=[H,ctypes.c_int]
                u.SetWindowPos.argtypes=[H,H,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.wintypes.UINT]
                if self._tv_proc.poll() is not None:
                    self._tv_enabled.set(False); _stop_helper(self._tv_proc); self._tv_proc=None; self._tv_hwnd=None
                    self._usc_status.configure(text='TV недоступен — проверь WebView2')
                elif (self._tv_folder/'error').exists():
                    self._tv_enabled.set(False)
                    self._usc_status.configure(text='TV: '+(self._tv_folder/'error').read_text(encoding='utf-8')[:150])
                    if self._tv_hwnd: u.ShowWindow(self._tv_hwnd,0)
                    _stop_helper(self._tv_proc); self._tv_proc=None; self._tv_hwnd=None
                else:
                    if not self._tv_hwnd and (self._tv_folder/'ready').exists():
                        hwnd=u.FindWindowW(None,self._tv_title)
                        if hwnd:
                            get=getattr(u,'GetWindowLongPtrW',u.GetWindowLongW); set_=getattr(u,'SetWindowLongPtrW',u.SetWindowLongW)
                            get.argtypes=[H,ctypes.c_int]; get.restype=ctypes.c_ssize_t; set_.argtypes=[H,ctypes.c_int,ctypes.c_ssize_t]
                            u.SetParent.argtypes=[H,H]; u.SetParent.restype=H
                            set_(hwnd,-16,(get(hwnd,-16)|0x40000000)&~0x80cf0000)
                            u.SetParent(hwnd,self._usc_canvas.winfo_id()); self._tv_hwnd=hwnd
                    request=self._tv_folder/'history.json'
                    if request.exists() and not self._usc_busy:
                        try:
                            wanted=json.loads(request.read_text(encoding='utf-8')); request.unlink()
                            if self._usc_loaded and wanted==list(self._usc_loaded) and self.current_market=='stocks' and self._us_chart_frame.winfo_ismapped(): self._load_us_chart(older=True)
                        except (OSError,ValueError): pass
                    if self._tv_hwnd:
                        self._fullscreen_request(self._tv_folder,self._usc_canvas,self._tv_hwnd)
                        if self._fullscreen_resize(self._usc_canvas,self._tv_hwnd):
                            self._native_chart_state=None
                            self.window.after(350,self._tv_poll); return
                        visible=self._tv_enabled.get() and self.current_market=='stocks' and self._us_chart_frame.winfo_ismapped() and self._usc_canvas.winfo_ismapped()
                        state=(self._tv_hwnd,bool(visible),self._usc_canvas.winfo_width(),self._usc_canvas.winfo_height())
                        if state!=getattr(self,'_native_chart_state',None):
                            u.ShowWindow(self._tv_hwnd,8 if visible else 0)
                            if visible:u.SetWindowPos(self._tv_hwnd,None,0,0,max(1,state[2]),max(1,state[3]),0x34)
                            self._native_chart_state=state
        except Exception as exc:
            self._tv_enabled.set(False); self._usc_status.configure(text='TV: '+str(exc)[:120])
        self.window.after(350,self._tv_poll)

    def _tv_send(self):
        if not self._tv_enabled.get() or self._tv_proc is None: return
        bars=self._usc_bars; daily=self._usc_tf.get()=='1D'
        data=[]; vw=[]; pv=vol=0; day=None
        for stamp,o,h,l,c,v in bars:
            t=int(datetime.fromisoformat(stamp).replace(tzinfo=__import__('datetime').timezone.utc).timestamp())
            regular=daily or '09:30'<stamp[11:16]<='16:00'
            data.append(dict(time=t,open=o,high=h,low=l,close=c,volume=v,regular=regular))
            if day!=stamp[:10]: day=stamp[:10]; pv=vol=0
            if regular and not daily: pv+=(h+l+c)/3*v; vol+=v
            vw.append(dict(time=t,value=pv/vol) if regular and vol and not daily else dict(time=t))
        levels=[]
        if self._usc_loaded:
            symbol=self._usc_loaded[0]
            latest=bars[-1][0][:10] if bars else ''
            current=[x['time'] for b,x in zip(bars,data) if x['regular'] and b[0][:10]==latest]
            prior=[x['time'] for b,x in zip(bars,data) if x['regular'] and b[0][:10]<latest]
            anchors=(prior[-1] if prior else None,current[0] if current else None)
            for p,name,color,on,anchor in zip(self._usc_session_levels.get(symbol,(None,None)),('Close','Open'),('#d29ce8','#62b9e8'),(self._usc_show_prev.get(),self._usc_show_open.get()),anchors):
                if on and p and p>0 and anchor is not None: levels.append(dict(price=p,title=name,color=color,anchor=anchor))
            for p in self._manual_levels().get(symbol,[]): levels.append(dict(price=p,title='',color='#e8b44d'))
        if self._usc_quote and self._usc_loaded and self._usc_quote[0]==self._usc_loaded[0]: levels.append(dict(price=self._usc_quote[1],title='',color=self._usc_quote_color,current=True))
        payload=json.dumps(dict(key=self._usc_loaded,bars=data,vwap=vw,levels=levels),allow_nan=False)
        if payload!=self._tv_payload:
            tmp=self._tv_folder/'data.tmp'; tmp.write_text(payload,encoding='utf-8'); tmp.replace(self._tv_folder/'data.json'); self._tv_payload=payload

    def _draw_us_chart(self):
        try: self._tv_send()
        except Exception as exc: self._usc_status.configure(text=str(exc)[:150])


if __name__=='__main__':
    mode = _startup_mode(sys.argv[1:], os.environ.get('ACTIVITY_SCANNER_HELPER') == '1')
    if mode == 'tv':
        tv_helper(sys.argv[2],sys.argv[3],sys.argv[4],sys.argv[5] if len(sys.argv)>5 else "stocks")
    elif mode == "finviz":
        try:
            # Run the same helper used by the Python build. In a frozen one-file
            # build this keeps the WebView windows hidden until the parent embeds
            # them, and preserves live ticker extraction + refresh IPC.
            import runpy
            helper_app = object.__new__(App)
            helper_script = helper_app._write_finviz_embed_helper()
            runpy.run_path(str(helper_script), run_name="__main__")
        except Exception as exc:
            import tkinter.messagebox as _messagebox
            _messagebox.showerror("Finviz", f"Не удалось запустить встроенный браузер:\n{exc}")
    elif mode == 'test':
        checks = {
            'frozen': bool(getattr(sys,'frozen',False)),
            'version': APP_VERSION,
            'stocks': _startup_mode(['--tv-helper','tmp','title','123']) == 'tv',
            'crypto': _startup_mode(['--tv-helper','tmp','title','123','crypto']) == 'tv',
            'finviz': _startup_mode(['--finviz-helper','up','down']) == 'finviz',
            'unknown_rejected': _startup_mode(['unexpected.py','--tv-helper']) == 'reject',
            'missing_rejected': _startup_mode(['--tv-helper']) == 'reject',
            'helper_no_args_rejected': _startup_mode([],True) == 'reject',
        }
        checks['ok'] = all(checks[k] for k in ('stocks','crypto','finviz','unknown_rejected','missing_rejected','helper_no_args_rejected'))
        Path(sys.argv[2]).write_text(json.dumps(checks), encoding='utf-8')
        sys.exit(0 if checks['ok'] else 2)
    elif mode == 'main':
        if not _acquire_main_mutex():
            sys.exit(0)
        root=tk.Tk()
        try: App(root); root.mainloop()
        finally:
            _stop_all_helpers()
            # Diagnostic only: a daemon timer never keeps the application alive.
            # If shutdown still stalls, record thread stacks without local variables.
            def shutdown_snapshot(stage):
                try:
                    import traceback
                    frames = sys._current_frames()
                    with (APP_DATA_DIR / 'shutdown_v296_10.log').open('a', encoding='utf-8') as log:
                        log.write(f'\n{datetime.now().isoformat()} {stage} pid={os.getpid()}\n')
                        for thread in threading.enumerate():
                            log.write(f'{thread.name} daemon={thread.daemon} ident={thread.ident}\n')
                            frame = frames.get(thread.ident)
                            if frame is not None:
                                for item in traceback.extract_stack(frame):
                                    log.write(f'  {Path(item.filename).name}:{item.lineno} {item.name}\n')
                except Exception:
                    pass
            shutdown_snapshot('mainloop returned')
            timer = threading.Timer(20, shutdown_snapshot, args=('still alive after 20 seconds',))
            timer.daemon = True
            timer.start()
    else:
        sys.exit(2)
