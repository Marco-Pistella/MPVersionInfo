/******************************************************************************
*
*  MPVersionInfo - file version information plugin for Far Manager 3 (x86 / x64)
*
*  Copyright (c) 2026 Marco Pistella - MIT License (see the file LICENSE)
*
*  Parts of this code derive from CrFileVerInfo:
*    Copyright (c) 2005, Creware
*    Copyright (c) 2006, Alexander Ogorodnikov
*    Copyright (c) 2010, Andrew Nefedkin
*  released under the BSD 3-clause license (see the file NOTICE.txt).
*
*  Shows the file version information and much more about a file: see MPVersionInfo.txt.
*
*  Far Manager 3 only (x86 / x64), built against the current Plugin SDK (common\).
*  The code needs no C runtime library, and uses only the instructions of the
*  baseline CPUs: i386 (no FPU needed: there is no floating point) and x86-64.
*
******************************************************************************/

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif

#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <bcrypt.h>
#include <plugin.hpp>

#include "guid.h"
#include "version.h"

#define PLUGIN_TITLE L"Version Info"

#ifndef ARRAYSIZE
#define ARRAYSIZE(a) (sizeof(a) / sizeof((a)[0]))
#endif

static PluginStartupInfo    g_Info;
static FarStandardFunctions g_FSF;

/******************************************************************************
*  Small helpers (no CRT needed)
******************************************************************************/

// "rep movsb" and "rep stosb" exist since the 8086. A plain loop could be turned by the
// compiler into a call to memcpy or memset, that is a function of the C runtime.
static void CopyBytes(void *pDst, const void *pSrc, size_t n)
{
#if defined(__GNUC__) && (defined(__i386__) || defined(__x86_64__))
	__asm__ __volatile__("rep movsb" : "+D" (pDst), "+S" (pSrc), "+c" (n) : : "memory");
#else
	BYTE       *d = (BYTE *) pDst;
	const BYTE *s = (const BYTE *) pSrc;

	while (n--) *d++ = *s++;
#endif
}

static void ZeroBytes(void *pDst, size_t n)
{
#if defined(__GNUC__) && (defined(__i386__) || defined(__x86_64__))
	__asm__ __volatile__("rep stosb" : "+D" (pDst), "+c" (n) : "a" (0) : "memory");
#else
	BYTE *d = (BYTE *) pDst;

	while (n--) *d++ = 0;
#endif
}

// A failed allocation is never hidden: the allocators only set this flag, and the
// operations that show a result (the details window, the table, the hashes) look at it
// when they are done and tell the user that the result may be incomplete. A plain store
// is enough: the flag only says that something failed (and an Interlocked function would
// need instructions that are not in the i386 baseline).
static volatile LONG g_MemFail = 0;

static void  MemFailReset() { g_MemFail = 0; }
static bool  MemFailed()    { return g_MemFail != 0; }

static void *MAlloc(size_t n)
{
	void *p = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n ? n : 1);

	if (p == NULL) g_MemFail = 1;

	return p;
}

static void *MRealloc(void *p, size_t n)
{
	if (p == NULL) return MAlloc(n);

	void *np = HeapReAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, p, n);

	if (np == NULL) g_MemFail = 1;

	return np;
}

static void MFree(void *p)
{
	if (p) HeapFree(GetProcessHeap(), 0, p);
}

static WORD Rd16(const BYTE *p)
{
	return (WORD) (p[0] | (p[1] << 8));
}

static DWORD Rd32(const BYTE *p)
{
	return (DWORD) p[0] | ((DWORD) p[1] << 8) | ((DWORD) p[2] << 16) | ((DWORD) p[3] << 24);
}

// writes exactly 4 upper-case hex digits (no terminating zero)
static void HexWord(wchar_t *pDst, WORD w)
{
	static const wchar_t digits[] = L"0123456789ABCDEF";

	pDst[0] = digits[(w >> 12) & 0xF];
	pDst[1] = digits[(w >>  8) & 0xF];
	pDst[2] = digits[(w >>  4) & 0xF];
	pDst[3] = digits[ w        & 0xF];
}

static bool ParseHex4(const wchar_t *p, WORD *pw)
{
	WORD w = 0;

	for (int i = 0; i < 4; i++)
	{
		wchar_t c = p[i];

		w = (WORD) (w << 4);

		if      (c >= L'0' && c <= L'9') w = (WORD) (w | (c - L'0'));
		else if (c >= L'A' && c <= L'F') w = (WORD) (w | (c - L'A' + 10));
		else if (c >= L'a' && c <= L'f') w = (WORD) (w | (c - L'a' + 10));
		else return false;
	}

	*pw = w;

	return true;
}

// Bounded copy and append. The texts of the translations have no fixed length, so they
// are never copied with lstrcpyW / lstrcatW into a buffer of a fixed size.
static void CopyStr(wchar_t *dst, size_t cap, const wchar_t *src)
{
	size_t i = 0;

	if (cap == 0) return;

	while (i + 1 < cap && src[i]) { dst[i] = src[i]; i++; }

	dst[i] = L'\0';
}

static void CatStr(wchar_t *dst, size_t cap, const wchar_t *src)
{
	size_t i = 0;

	while (i < cap && dst[i]) i++;

	if (i < cap) CopyStr(dst + i, cap - i, src);
}

/******************************************************************************
*  Translations (.lng files) and configuration
******************************************************************************/

struct TRANSENTRY
{
	wchar_t *key;
	wchar_t *text;
};

static TRANSENTRY *g_pTrans   = NULL;
static size_t      g_nTrans   = 0;
static size_t      g_capTrans = 0;

static bool StrEqW(const wchar_t *a, const wchar_t *b)
{
	while (*a && *a == *b) { a++; b++; }

	return *a == *b;
}

// The English text is the key: without a translation it is shown as it is.
static const wchar_t *T(const wchar_t *en)
{
	for (size_t i = 0; i < g_nTrans; i++)
	{
		if (StrEqW(g_pTrans[i].key, en)) return g_pTrans[i].text;
	}

	return en;
}

static void TransClear()
{
	for (size_t i = 0; i < g_nTrans; i++)
	{
		MFree(g_pTrans[i].key);
		MFree(g_pTrans[i].text);
	}

	MFree(g_pTrans);

	g_pTrans   = NULL;
	g_nTrans   = 0;
	g_capTrans = 0;
}

// takes ownership of both strings
static void TransAdd(wchar_t *key, wchar_t *text)
{
	if (g_nTrans == g_capTrans)
	{
		const size_t   ncap = g_capTrans ? g_capTrans * 2 : 128;
		TRANSENTRY    *nt   = (TRANSENTRY *) MRealloc(g_pTrans, ncap * sizeof(TRANSENTRY));

		if (nt == NULL)
		{
			MFree(key);
			MFree(text);

			return;
		}

		g_pTrans   = nt;
		g_capTrans = ncap;
	}

	g_pTrans[g_nTrans].key  = key;
	g_pTrans[g_nTrans].text = text;
	g_nTrans++;
}

static bool HasPrefixW(const wchar_t *p, const wchar_t *prefix)
{
	while (*prefix)
	{
		if (*p++ != *prefix++) return false;
	}

	return true;
}

// A quoted string with the escapes \\ \" \n \t. *pp points at the opening quote and
// is moved after the closing one. Returns a new string, or NULL if it is malformed.
static wchar_t *ParseQuoted(const wchar_t **pp)
{
	const wchar_t *p = *pp;

	if (*p != L'"') return NULL;

	p++;

	size_t         n = 0;
	const wchar_t *q = p;

	while (*q && *q != L'"' && *q != L'\n')
	{
		if (*q == L'\\' && q[1]) q++;

		n++;
		q++;
	}

	if (*q != L'"') return NULL;

	wchar_t *out = (wchar_t *) MAlloc((n + 1) * sizeof(wchar_t));

	if (out == NULL) return NULL;

	size_t o = 0;

	while (p < q)
	{
		wchar_t c = *p++;

		if (c == L'\\' && p < q)
		{
			c = *p++;

			if (c == L'n')      c = L'\n';
			else if (c == L't') c = L'\t';
		}

		out[o++] = c;
	}

	out[o] = L'\0';
	*pp      = q + 1;

	return out;
}

// A translation is used as it is (the texts with % codes are format strings of wsprintfW),
// so it is accepted only if it is not too long for the buffers of the program and if it
// has the same % codes as the English text.
#define TRANS_MAXLEN 120

// The % codes of a text as a string of letters: "%d.%d" -> "dd", "%d%%" -> "d%".
static void FormatCodes(const wchar_t *s, wchar_t *out, size_t cap)
{
	size_t o = 0;

	while (*s)
	{
		if (*s++ != L'%') continue;

		wchar_t code;

		if (*s == L'%')
		{
			code = L'%';
			s++;
		}
		else
		{
			// flags, width and precision: only a '*' matters, because it takes an argument
			while (*s && !((*s >= L'a' && *s <= L'z') || (*s >= L'A' && *s <= L'Z')))
			{
				if (*s == L'*' && o + 1 < cap) out[o++] = L'*';

				s++;
			}

			if (*s == L'\0') code = L'?'; // a % that has no letter for its type
			else             code = *s++;
		}

		if (o + 1 < cap) out[o++] = code;
	}

	out[o] = L'\0';
}

static bool FormatCodesMatch(const wchar_t *key, const wchar_t *text)
{
	bool hasCodes = false;

	for (const wchar_t *p = key; *p; p++)
	{
		if (*p == L'%') { hasCodes = true; break; }
	}

	if (!hasCodes) return true; // the text is not used as a format string

	wchar_t a[16];
	wchar_t b[16];

	FormatCodes(key, a, ARRAYSIZE(a));
	FormatCodes(text, b, ARRAYSIZE(b));

	return StrEqW(a, b);
}

// The text of a .lng file:
//   .Language=de,Deutsch                       (code and name of the language)
//   "English text" = "Translated text"
//   ; comment
// load == false: only the header is read (code and name are returned).
static void ParseLng(const wchar_t *text, bool load, wchar_t *code, size_t capCode, wchar_t *name, size_t capName)
{
	const wchar_t *p = text;

	if (code) code[0] = L'\0';
	if (name) name[0] = L'\0';

	if (*p == 0xFEFF) p++;

	while (*p)
	{
		while (*p == L' ' || *p == L'\t') p++;

		if (*p == L'.' && HasPrefixW(p, L".Language="))
		{
			p += 10;

			size_t n = 0;

			while (*p && *p != L',' && *p != L'\r' && *p != L'\n')
			{
				if (code && n + 1 < capCode && *p != L' ') code[n++] = *p;

				p++;
			}

			if (code) code[n] = L'\0';

			if (*p == L',')
			{
				p++;

				while (*p == L' ') p++;

				n = 0;

				while (*p && *p != L'\r' && *p != L'\n')
				{
					if (name && n + 1 < capName) name[n++] = *p;

					p++;
				}

				while (n > 0 && name && name[n - 1] == L' ') n--;

				if (name) name[n] = L'\0';
			}
		}
		else if (*p == L'"' && load)
		{
			wchar_t *key = ParseQuoted(&p);

			if (key != NULL)
			{
				while (*p == L' ' || *p == L'\t') p++;

				wchar_t *val = NULL;

				if (*p == L'=')
				{
					p++;

					while (*p == L' ' || *p == L'\t') p++;

					val = ParseQuoted(&p);
				}

				if (val != NULL && val[0] != L'\0' && lstrlenW(val) <= TRANS_MAXLEN && FormatCodesMatch(key, val)) TransAdd(key, val);
				else                                { MFree(key); MFree(val); }
			}
		}

		// the rest of the line
		while (*p && *p != L'\n') p++;

		if (*p) p++;
	}
}

// What the plugin shows
enum
{
	SECT_FILE     = 1,
	SECT_PE       = 2,
	SECT_NET      = 4,
	SECT_SIGN     = 8,
	SECT_MANIFEST = 16,
	SECT_VERSION  = 32,
	SECT_CHECKS   = 64,
	SECT_ALL      = 127
};

struct CONFIG
{
	wchar_t lang[16];     // "auto", "en" or the code of a .lng file
	DWORD   sections;     // SECT_xxx: the sections of the details
	bool    tableSig;     // verify the signatures in the table of several files
	bool    revocation;   // check the revocation of the certificates (online, slow)
};

static CONFIG g_Cfg = { L"auto", SECT_ALL, true, false };

/******************************************************************************
*  Growable string
******************************************************************************/

struct STRBUF
{
	wchar_t *p;
	size_t   len;
	size_t   cap;
};

static bool SbAppend(STRBUF *sb, const wchar_t *s, size_t n)
{
	size_t need = sb->len + n + 1;

	if (need > sb->cap)
	{
		size_t ncap = sb->cap ? sb->cap : 256;

		while (ncap < need) ncap *= 2;

		wchar_t *np = (wchar_t *) MRealloc(sb->p, ncap * sizeof(wchar_t));

		if (np == NULL) return false;

		sb->p   = np;
		sb->cap = ncap;
	}

	for (size_t i = 0; i < n; i++) sb->p[sb->len + i] = s[i];

	sb->len += n;
	sb->p[sb->len] = L'\0';

	return true;
}

static bool SbAppendStr(STRBUF *sb, const wchar_t *s)
{
	return SbAppend(sb, s, lstrlenW(s));
}

/******************************************************************************
*  The report: a list of sections and "label: value" pairs
******************************************************************************/

enum { EK_SECTION, EK_PAIR, EK_TEXT };

struct ENTRY
{
	int    kind;
	int    cat;      // SECT_xxx of the section the entry belongs to (0: always shown)
	size_t labelOfs; // offsets into REPORT::text (the buffer may be reallocated)
	size_t valueOfs;
};

struct REPORT
{
	STRBUF  text;
	ENTRY  *e;
	size_t  n;
	size_t  cap;
	int     curCat;  // category of the last section
};

static bool RepAddEx(REPORT *r, int kind, const wchar_t *label, int labelLen, const wchar_t *value, int valueLen)
{
	if (label == NULL) { label = L""; labelLen = 0; }
	if (value == NULL) { value = L""; valueLen = 0; }
	if (labelLen < 0) labelLen = lstrlenW(label);
	if (valueLen < 0) valueLen = lstrlenW(value);

	if (r->n == r->cap)
	{
		size_t ncap = r->cap ? r->cap * 2 : 64;
		ENTRY *ne   = (ENTRY *) MRealloc(r->e, ncap * sizeof(ENTRY));

		if (ne == NULL) return false;

		r->e   = ne;
		r->cap = ncap;
	}

	ENTRY *en = &r->e[r->n];

	en->kind     = kind;
	en->cat      = r->curCat;
	en->labelOfs = r->text.len;

	if (!SbAppend(&r->text, label, (size_t) labelLen) || !SbAppend(&r->text, L"", 1)) return false;

	en->valueOfs = r->text.len;

	if (!SbAppend(&r->text, value, (size_t) valueLen) || !SbAppend(&r->text, L"", 1)) return false;

	r->n++;

	return true;
}

static void RepSection(REPORT *r, const wchar_t *title, int cat)
{
	r->curCat = cat;

	RepAddEx(r, EK_SECTION, title, -1, NULL, 0);
}

// removes the sections that are not enabled (cat == 0: always kept)
static void RepFilter(REPORT *r, DWORD mask)
{
	size_t o = 0;

	for (size_t i = 0; i < r->n; i++)
	{
		const int cat = r->e[i].cat;

		if (cat == 0 || (mask & (DWORD) cat)) r->e[o++] = r->e[i];
	}

	r->n = o;
}

static void RepPair(REPORT *r, const wchar_t *label, const wchar_t *value)
{
	RepAddEx(r, EK_PAIR, label, -1, value, -1);
}

static void RepText(REPORT *r, const wchar_t *text)
{
	RepAddEx(r, EK_TEXT, NULL, 0, text, -1);
}

static void RepFree(REPORT *r)
{
	MFree(r->text.p);
	MFree(r->e);
	ZeroBytes(r, sizeof(*r));
}

/******************************************************************************
*  Rendering of the report into lines of text (optionally wrapped)
******************************************************************************/

struct LINE
{
	wchar_t *text;
	bool     sep;
};

struct LINES
{
	LINE   *a;
	size_t  n;
	size_t  cap;
	size_t  maxLen;
};

static void LinesPush(LINES *L, wchar_t *owned, size_t len, bool sep)
{
	if (L->n == L->cap)
	{
		size_t ncap = L->cap ? L->cap * 2 : 64;
		LINE  *na   = (LINE *) MRealloc(L->a, ncap * sizeof(LINE));

		if (na == NULL) { MFree(owned); return; }

		L->a   = na;
		L->cap = ncap;
	}

	L->a[L->n].text = owned;
	L->a[L->n].sep  = sep;
	L->n++;

	if (!sep && len > L->maxLen) L->maxLen = len;
}

static void LinesFree(LINES *L)
{
	for (size_t i = 0; i < L->n; i++) MFree(L->a[i].text);

	MFree(L->a);
	ZeroBytes(L, sizeof(*L));
}

static wchar_t Sanitize(wchar_t c)
{
	return c < 0x20 ? L' ' : c;
}

static void EmitLine(LINES *L, const wchar_t *label, size_t labelLen, size_t prefixW, bool useLabel, const wchar_t *text, size_t n)
{
	wchar_t *s = (wchar_t *) MAlloc((prefixW + n + 1) * sizeof(wchar_t));
	size_t   i = 0;

	if (s == NULL) return;

	if (useLabel)
	{
		size_t m = labelLen;

		if (prefixW && m > prefixW - 1) m = prefixW - 1;

		for (size_t k = 0; k < m; k++) s[i++] = Sanitize(label[k]);
	}

	while (i < prefixW) s[i++] = L' ';

	for (size_t k = 0; k < n; k++) s[i++] = Sanitize(text[k]);

	s[i] = L'\0';

	LinesPush(L, s, i, false);
}

// wrapW == 0: no wrapping at all
static void RenderReport(const REPORT *r, size_t wrapW, size_t labelW, LINES *L)
{
	for (size_t i = 0; i < r->n; i++)
	{
		const ENTRY   *e     = &r->e[i];
		const wchar_t *label = r->text.p + e->labelOfs;
		const wchar_t *value = r->text.p + e->valueOfs;

		if (e->kind == EK_SECTION)
		{
			size_t   n = (size_t) lstrlenW(label);
			wchar_t *s = (wchar_t *) MAlloc((n + 1) * sizeof(wchar_t));

			if (s != NULL)
			{
				for (size_t k = 0; k < n; k++) s[k] = Sanitize(label[k]);

				LinesPush(L, s, n, true);
			}

			continue;
		}

		const size_t prefixW  = e->kind == EK_PAIR ? labelW : 0;
		const size_t labelLen = (size_t) lstrlenW(label);
		size_t       avail    = 0;

		if (wrapW) avail = wrapW > prefixW + 10 ? wrapW - prefixW : 10;

		// ignore trailing blanks and line breaks of the value
		const wchar_t *vend = value + lstrlenW(value);

		while (vend > value && (vend[-1] == L'\r' || vend[-1] == L'\n' || vend[-1] == L' ')) vend--;

		bool           first = true;
		const wchar_t *p     = value;

		for (;;)
		{
			// one logical line: up to the next line break
			const wchar_t *q = p;

			while (q < vend && *q != L'\n') q++;

			const wchar_t *lend = q;

			if (lend > p && lend[-1] == L'\r') lend--;

			const wchar_t *s = p;

			for (;;)
			{
				size_t remain = (size_t) (lend - s);
				size_t take   = remain;

				if (avail && remain > avail)
				{
					take = avail;

					// prefer to break at a blank
					for (size_t k = avail; k > avail / 2; k--)
					{
						if (s[k] == L' ') { take = k; break; }
					}
				}

				EmitLine(L, label, labelLen, prefixW, first && e->kind == EK_PAIR, s, take);

				first = false;
				s    += take;

				while (s < lend && *s == L' ') s++;

				if (s >= lend) break;
			}

			if (q >= vend) break;

			p = q + 1;
		}
	}
}

static size_t ComputeLabelWidth(const REPORT *r)
{
	size_t maxLabel = 0;

	for (size_t i = 0; i < r->n; i++)
	{
		if (r->e[i].kind != EK_PAIR) continue;

		size_t n = (size_t) lstrlenW(r->text.p + r->e[i].labelOfs);

		if (n > maxLabel) maxLabel = n;
	}

	size_t w = maxLabel + 2;

	if (w < 18) w = 18;
	if (w > 32) w = 32;

	return w;
}

/******************************************************************************
*  Dialog with a scrollable list
******************************************************************************/

enum
{
	ID_BOX = 0,
	ID_LIST,
	ID_SEP,
	ID_COPY,
	ID_HASH,
	ID_CLOSE,
	ID_COUNT
};

static const wchar_t *g_pszClipText = NULL;
static bool           g_bHashButton = false;

static void DoCopy(HANDLE hDlg, intptr_t idButton)
{
	if (g_pszClipText == NULL) return;

	if (g_FSF.CopyToClipboard(FCT_STREAM, g_pszClipText))
	{
		const wchar_t *pszCopied = T(L"Copied!");

		FarDialogItemData d;

		d.StructSize = sizeof(d);
		d.PtrLength  = (size_t) lstrlenW(pszCopied);
		d.PtrData    = (wchar_t *) pszCopied;

		g_Info.SendDlgMessage(hDlg, DM_SETTEXT, idButton, &d);
	}
}

static intptr_t WINAPI DlgProc(HANDLE hDlg, intptr_t Msg, intptr_t Param1, void *Param2)
{
	switch (Msg)
	{
	case DN_BTNCLICK:
		if (Param1 == ID_COPY)
		{
			DoCopy(hDlg, ID_COPY);

			return TRUE;
		}
		break;

	case DN_CONTROLINPUT:
		{
			const INPUT_RECORD *rec = (const INPUT_RECORD *) Param2;

			if (rec != NULL && rec->EventType == KEY_EVENT && rec->Event.KeyEvent.bKeyDown)
			{
				const WORD  vk   = rec->Event.KeyEvent.wVirtualKeyCode;
				const DWORD ctl  = rec->Event.KeyEvent.dwControlKeyState;
				const bool  ctrl = (ctl & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED)) != 0;
				const bool  alt  = (ctl & (LEFT_ALT_PRESSED | RIGHT_ALT_PRESSED)) != 0;

				if (!alt && ((vk == VK_F5 && !ctrl) || (ctrl && (vk == 'C' || vk == VK_INSERT))))
				{
					DoCopy(hDlg, ID_COPY);

					return TRUE;
				}

				if (vk == VK_F6 && !ctrl && !alt && g_bHashButton)
				{
					g_Info.SendDlgMessage(hDlg, DM_CLOSE, ID_HASH, NULL);

					return TRUE;
				}

				if (vk == VK_RETURN && Param1 == ID_LIST && !ctrl && !alt)
				{
					g_Info.SendDlgMessage(hDlg, DM_CLOSE, ID_CLOSE, NULL);

					return TRUE;
				}
			}
		}
		break;
	}

	return g_Info.DefDlgProc(hDlg, Msg, Param1, Param2);
}

static intptr_t Clamp(intptr_t v, intptr_t lo, intptr_t hi)
{
	if (v > hi) v = hi;
	if (v < lo) v = lo;

	return v;
}

static void MsgBox(const wchar_t *pszMsg, const wchar_t *pszTitle, BOOL bError = FALSE)
{
	const wchar_t *Msg[] = {
		pszTitle,
		pszMsg,
		L"\x01"
	};

	g_Info.Message(&PLUGIN_GUID, NULL, (bError ? FMSG_WARNING : 0) | FMSG_LEFTALIGN | FMSG_MB_OK, NULL, Msg, ARRAYSIZE(Msg), 0);
}

// Returns ID_HASH when the user asked for the hashes, 0 otherwise.
// pszSelectSection: the first line below the section with this title is selected
static int ShowReport(const REPORT *rep, const wchar_t *pszTitle, bool bHashButton, const wchar_t *pszSelectSection)
{
	int result = 0;

	// What fails to be allocated while the text is prepared (lines of the window, text for
	// the clipboard) is reported below. The flag is cleared here: what failed while the
	// report was collected has already been reported by the caller.
	MemFailReset();

	const size_t labelW = ComputeLabelWidth(rep);

	// 1st pass: no wrapping, to find out how wide the dialog should be, and
	// to get the text for the clipboard
	LINES flat;
	ZeroBytes(&flat, sizeof(flat));
	RenderReport(rep, 0, labelW, &flat);

	STRBUF clip;
	ZeroBytes(&clip, sizeof(clip));

	for (size_t i = 0; i < flat.n; i++)
	{
		if (flat.a[i].sep)
		{
			if (i) SbAppend(&clip, L"\r\n", 2);

			SbAppend(&clip, L"[", 1);
			SbAppendStr(&clip, flat.a[i].text);
			SbAppend(&clip, L"]\r\n", 3);
		}
		else
		{
			SbAppendStr(&clip, flat.a[i].text);
			SbAppend(&clip, L"\r\n", 2);
		}
	}

	// size of the Far window
	intptr_t farW = 80;
	intptr_t farH = 25;
	SMALL_RECT rc;

	ZeroBytes(&rc, sizeof(rc));

	if (g_Info.AdvControl(&PLUGIN_GUID, ACTL_GETFARRECT, 0, &rc))
	{
		intptr_t w = rc.Right - rc.Left + 1;
		intptr_t h = rc.Bottom - rc.Top + 1;

		if (w >= 40 && h >= 10) { farW = w; farH = h; }
	}

	// The text area of the list is narrower than the list itself: Far keeps a blank
	// column on the left, one for the overflow mark and one for the scroll bar
	const intptr_t W     = Clamp((intptr_t) flat.maxLen + 13, 60, farW - 4 < 40 ? 40 : farW - 4);
	const size_t   wrapW = (size_t) (W - 13);

	// 2nd pass: wrapped to the width of the list
	LINES lines;
	ZeroBytes(&lines, sizeof(lines));
	RenderReport(rep, wrapW, labelW, &lines);

	const intptr_t H = Clamp((intptr_t) lines.n + 6, 12, farH - 2 < 10 ? 10 : farH - 2);

	FarListItem *items = (FarListItem *) MAlloc((lines.n ? lines.n : 1) * sizeof(FarListItem));

	// The window is shown anyway when it can be, but never as if it were complete
	if (items == NULL || MemFailed())
	{
		MsgBox(items == NULL ? T(L"Not enough memory") : T(L"Not enough memory: the information shown may be incomplete"), pszTitle, TRUE);
	}

	if (items != NULL)
	{
		for (size_t i = 0; i < lines.n; i++)
		{
			items[i].Flags = lines.a[i].sep ? LIF_SEPARATOR : LIF_NONE;
			items[i].Text  = lines.a[i].text;

			if (pszSelectSection != NULL && i > 0 && lines.a[i - 1].sep && !lines.a[i].sep &&
				lstrcmpW(lines.a[i - 1].text, pszSelectSection) == 0)
			{
				items[i].Flags |= LIF_SELECTED;
			}
		}

		FarList list;

		list.StructSize  = sizeof(FarList);
		list.ItemsNumber = lines.n;
		list.Items       = items;

		FarDialogItem di[ID_COUNT];

		ZeroBytes(di, sizeof(di));

		di[ID_BOX].Type  = DI_DOUBLEBOX;
		di[ID_BOX].X1    = 3;
		di[ID_BOX].Y1    = 1;
		di[ID_BOX].X2    = W - 4;
		di[ID_BOX].Y2    = H - 2;
		di[ID_BOX].Data  = pszTitle;

		di[ID_LIST].Type      = DI_LISTBOX;
		di[ID_LIST].X1        = 4;
		di[ID_LIST].Y1        = 2;
		di[ID_LIST].X2        = W - 5;
		di[ID_LIST].Y2        = H - 5;
		di[ID_LIST].ListItems = &list;
		di[ID_LIST].Flags     = DIF_LISTNOBOX | DIF_LISTNOCLOSE | DIF_FOCUS;

		di[ID_SEP].Type  = DI_TEXT;
		di[ID_SEP].X1    = -1;
		di[ID_SEP].Y1    = H - 4;
		di[ID_SEP].X2    = 0;
		di[ID_SEP].Y2    = H - 4;
		di[ID_SEP].Flags = DIF_SEPARATOR;

		di[ID_COPY].Type  = DI_BUTTON;
		di[ID_COPY].Y1    = H - 3;
		di[ID_COPY].Y2    = H - 3;
		di[ID_COPY].Flags = DIF_CENTERGROUP | DIF_BTNNOCLOSE;
		di[ID_COPY].Data  = T(L"Copy (F5)");

		di[ID_HASH].Type  = DI_BUTTON;
		di[ID_HASH].Y1    = H - 3;
		di[ID_HASH].Y2    = H - 3;
		di[ID_HASH].Flags = DIF_CENTERGROUP | (bHashButton ? 0 : DIF_HIDDEN);
		di[ID_HASH].Data  = T(L"Hashes (F6)");

		di[ID_CLOSE].Type  = DI_BUTTON;
		di[ID_CLOSE].Y1    = H - 3;
		di[ID_CLOSE].Y2    = H - 3;
		di[ID_CLOSE].Flags = DIF_CENTERGROUP | DIF_DEFAULTBUTTON;
		di[ID_CLOSE].Data  = T(L"Close");

		g_pszClipText = clip.p;
		g_bHashButton = bHashButton;

		HANDLE hDlg = g_Info.DialogInit(&PLUGIN_GUID, &PLUGIN_DIALOG_GUID, -1, -1, W, H, NULL, di, ID_COUNT, 0, FDLG_NONE, DlgProc, NULL);

		if (hDlg != INVALID_HANDLE_VALUE)
		{
			if (g_Info.DialogRun(hDlg) == ID_HASH && bHashButton) result = ID_HASH;

			g_Info.DialogFree(hDlg);
		}

		g_pszClipText = NULL;
		g_bHashButton = false;

		MFree(items);
	}

	LinesFree(&lines);
	LinesFree(&flat);
	MFree(clip.p);

	return result;
}

/******************************************************************************
*  Formatting helpers
******************************************************************************/

// The division by 10 is done on pieces of 16 bits: a 64 bit division would be a call to
// the compiler library on 32 bit CPUs.
static size_t U64ToStr(unsigned long long v, wchar_t *out) // out: at least 24 characters
{
	wchar_t tmp[24];
	size_t  n = 0;
	DWORD   limb[4];

	limb[0] = (DWORD) (v >> 48) & 0xFFFF;
	limb[1] = (DWORD) (v >> 32) & 0xFFFF;
	limb[2] = (DWORD) (v >> 16) & 0xFFFF;
	limb[3] = (DWORD) v & 0xFFFF;

	for (;;)
	{
		DWORD rem  = 0;
		bool  zero = true;

		for (int i = 0; i < 4; i++)
		{
			const DWORD cur = (rem << 16) | limb[i];

			limb[i] = cur / 10;
			rem     = cur % 10;

			if (limb[i]) zero = false;
		}

		tmp[n++] = (wchar_t) (L'0' + rem);

		if (zero) break;
	}

	for (size_t i = 0; i < n; i++) out[i] = tmp[n - 1 - i];

	out[n] = L'\0';

	return n;
}

// 1234567 -> 1.234.567 (separator of the user's locale); out: at least 40 characters
static void FormatGrouped(unsigned long long v, wchar_t *out)
{
	wchar_t digits[24];
	wchar_t sep[8];
	size_t  n = U64ToStr(v, digits);
	size_t  o = 0;

	if (GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_STHOUSAND, sep, 8) <= 1 || sep[0] == L'\0')
	{
		sep[0] = L',';
	}

	for (size_t i = 0; i < n; i++)
	{
		if (i && ((n - i) % 3) == 0) out[o++] = sep[0];

		out[o++] = digits[i];
	}

	out[o] = L'\0';
}

// out: at least 192 characters
static void FormatSize(unsigned long long size, wchar_t *out)
{
	static const wchar_t *units[] = { L"KiB", L"MiB", L"GiB", L"TiB" };

	wchar_t num[40];

	FormatGrouped(size, num);

	lstrcpyW(out, num);
	lstrcatW(out, T(L" bytes"));

	if (size >= 1024)
	{
		// KiB, MiB, GiB or TiB: the unit is 2 ^ shift (shifts, because of the 32 bit CPUs)
		int u = 0;

		while (u < 3 && (size >> (10 * (u + 2))) != 0) u++;

		const unsigned           shift = 10 * (u + 1);
		const unsigned long long rem   = size & ((1ULL << shift) - 1);
		const unsigned           frac  = (unsigned) (((rem << 6) + (rem << 5) + (rem << 2)) >> shift); // rem * 100 / 2 ^ shift

		wchar_t tmp[48];

		wsprintfW(tmp, L" (%u.%02u %s)", (unsigned) (size >> shift), frac, units[u]);
		lstrcatW(out, tmp);
	}
}

// out: at least 128 characters
static void FormatFileTimeStr(const FILETIME *ft, wchar_t *out)
{
	FILETIME   lft;
	SYSTEMTIME st;

	if ((ft->dwLowDateTime | ft->dwHighDateTime) && FileTimeToLocalFileTime(ft, &lft) && FileTimeToSystemTime(&lft, &st))
	{
		wsprintfW(out, L"%02d/%02d/%d  %02d:%02d:%02d", st.wDay, st.wMonth, st.wYear, st.wHour, st.wMinute, st.wSecond);
	}
	else
	{
		lstrcpyW(out, T(L"n/a"));
	}
}

// cap: the size of out in characters
static void FormatAttributes(DWORD attr, wchar_t *out, size_t cap)
{
	static const struct
	{
		DWORD          bit;
		const wchar_t *name;
	} Names[] =
	{
		{ FILE_ATTRIBUTE_READONLY,            L"Read-only"     },
		{ FILE_ATTRIBUTE_HIDDEN,              L"Hidden"        },
		{ FILE_ATTRIBUTE_SYSTEM,              L"System"        },
		{ FILE_ATTRIBUTE_DIRECTORY,           L"Directory"     },
		{ FILE_ATTRIBUTE_ARCHIVE,             L"Archive"       },
		{ FILE_ATTRIBUTE_COMPRESSED,          L"Compressed"    },
		{ FILE_ATTRIBUTE_ENCRYPTED,           L"Encrypted"     },
		{ FILE_ATTRIBUTE_TEMPORARY,           L"Temporary"     },
		{ FILE_ATTRIBUTE_REPARSE_POINT,       L"Reparse point" },
		{ FILE_ATTRIBUTE_SPARSE_FILE,         L"Sparse"        },
		{ FILE_ATTRIBUTE_OFFLINE,             L"Offline"       },
		{ FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, L"Not indexed"   }
	};

	out[0] = L'\0';

	for (size_t i = 0; i < ARRAYSIZE(Names); i++)
	{
		if (attr & Names[i].bit)
		{
			if (out[0]) CatStr(out, cap, L", ");

			CatStr(out, cap, T(Names[i].name));
		}
	}

	if (!out[0]) CopyStr(out, cap, T(L"Normal"));
}

/******************************************************************************
*  Language names
******************************************************************************/

static const wchar_t g_szLangIndependent[] = L"language independent";
static const wchar_t g_szUnknown[]         = L"unknown";

// pDst: at least cchDst (>= 32) characters
static void GetLanguageName(WORD wLanguage, wchar_t *pDst, int cchDst)
{
	if (wLanguage == 0)
	{
		CopyStr(pDst, (size_t) cchDst, T(g_szLangIndependent));
	}
	else if (GetLocaleInfoW(wLanguage, LOCALE_SLANGUAGE, pDst, cchDst) <= 1)
	{
		CopyStr(pDst, (size_t) cchDst, T(g_szUnknown));
	}
}

struct LANGANDCODEPAGE
{
	WORD wLanguage;
	WORD wCodePage;
};

/******************************************************************************
*  Data collected while reading the version resource, used by the checks
******************************************************************************/

struct VERINFO
{
	bool    hasFixed;
	DWORD   fvMS, fvLS; // numeric file version
	DWORD   pvMS, pvLS; // numeric product version
	wchar_t fileVer[80];
	wchar_t prodVer[80];
	wchar_t origName[260];
	wchar_t desc[128];
	wchar_t company[96];
	wchar_t product[96];
};

// The strings used by the columns and by the checks (version, description, company...)
// come from the FIRST string table of the resource, in the order of the file, and the
// first non-empty value of a key wins. The details window shows all the tables.
static void CaptureStr(wchar_t *dst, size_t cap, const wchar_t *v, size_t n)
{
	if (dst[0]) return; // only the first table counts

	if (n > cap - 1) n = cap - 1;

	for (size_t i = 0; i < n; i++) dst[i] = v[i];

	dst[n] = L'\0';
}

/******************************************************************************
*  Version information: fixed part
******************************************************************************/

static const wchar_t* GetFileTypeName(DWORD dwFileType)
{
	switch (dwFileType)
	{
	case VFT_APP:        return T(L"application");
	case VFT_DLL:        return T(L"dynamic-link library");
	case VFT_DRV:        return T(L"device driver");
	case VFT_FONT:       return T(L"font");
	case VFT_VXD:        return T(L"virtual device");
	case VFT_STATIC_LIB: return T(L"static-link library");
	}
	return T(L"unknown");
}

static const wchar_t* GetDriverSubtypeName(DWORD dwSubtype)
{
	switch (dwSubtype)
	{
	case VFT2_DRV_PRINTER:           return T(L"printer driver");
	case VFT2_DRV_KEYBOARD:          return T(L"keyboard driver");
	case VFT2_DRV_LANGUAGE:          return T(L"language driver");
	case VFT2_DRV_DISPLAY:           return T(L"display driver");
	case VFT2_DRV_MOUSE:             return T(L"mouse driver");
	case VFT2_DRV_NETWORK:           return T(L"network driver");
	case VFT2_DRV_SYSTEM:            return T(L"system driver");
	case VFT2_DRV_INSTALLABLE:       return T(L"installable driver");
	case VFT2_DRV_SOUND:             return T(L"sound driver");
	case VFT2_DRV_COMM:              return T(L"communications driver");
	case VFT2_DRV_INPUTMETHOD:       return T(L"input method editor");
	case VFT2_DRV_VERSIONED_PRINTER: return T(L"versioned printer driver");
	}
	return T(L"unknown");
}

static const wchar_t* GetFontSubtypeName(DWORD dwSubtype)
{
	switch (dwSubtype)
	{
	case VFT2_FONT_RASTER:   return T(L"raster font");
	case VFT2_FONT_VECTOR:   return T(L"vector font");
	case VFT2_FONT_TRUETYPE: return T(L"TrueType font");
	}
	return T(L"unknown");
}

static const wchar_t* GetOSName(DWORD dwFileOS)
{
	switch (dwFileOS)
	{
	case VOS_DOS:           return L"MS-DOS";
	case VOS_OS216:         return L"OS/2 (16 bit)";
	case VOS_OS232:         return L"OS/2 (32 bit)";
	case VOS_NT:
	case VOS_NT_WINDOWS32:  return L"Windows NT/2000/XP/2003";
	case VOS_WINCE:         return L"Windows CE";
	case VOS__WINDOWS16:    return L"Windows (16 bit)";
	case VOS__PM16:         return L"PM (16 bit)";
	case VOS__PM32:         return L"PM (32 bit)";
	case VOS__WINDOWS32:    return L"Windows (32 bit)";
	case VOS_DOS_WINDOWS16: return L"Windows (16 bit) with MS-DOS";
	case VOS_DOS_WINDOWS32: return L"Windows (32 bit) with MS-DOS";
	case VOS_OS216_PM16:    return L"OS/2 with PM (16 bit)";
	case VOS_OS232_PM32:    return L"OS/2 with PM (32 bit)";
	}
	return T(L"unknown");
}

// true if the n bytes at p are inside of the buffer [base, base + total)
static bool InBuffer(const void *base, size_t total, const void *p, size_t n)
{
	const uintptr_t b = (uintptr_t) base;
	const uintptr_t q = (uintptr_t) p;

	if (q < b) return false;

	const uintptr_t ofs = q - b;

	return ofs <= total && n <= total - ofs;
}

#ifndef VS_FFI_SIGNATURE
#define VS_FFI_SIGNATURE 0xFEEF04BDL
#endif

// Adds the fixed part of the version information. Returns false if there is none, or if
// it is not a valid VS_FIXEDFILEINFO (a damaged resource): its fields would be numbers that
// mean nothing, and could even be beyond the end of the data. total = size of pData.
static bool AddFixedSection(REPORT *r, const void *pData, size_t total, VERINFO *vi)
{
	VS_FIXEDFILEINFO *pFFI = NULL;
	UINT              siz  = 0;
	wchar_t           sz[192];

	if (!VerQueryValueW(pData, L"\\", (LPVOID *) &pFFI, &siz) || pFFI == NULL)
	{
		return false;
	}

	if ((size_t) siz < sizeof(VS_FIXEDFILEINFO) || !InBuffer(pData, total, pFFI, sizeof(VS_FIXEDFILEINFO)) ||
		pFFI->dwSignature != (DWORD) VS_FFI_SIGNATURE)
	{
		return false;
	}

	RepSection(r, T(L"Version resource"), SECT_VERSION);

	vi->hasFixed = true;
	vi->fvMS     = pFFI->dwFileVersionMS;
	vi->fvLS     = pFFI->dwFileVersionLS;
	vi->pvMS     = pFFI->dwProductVersionMS;
	vi->pvLS     = pFFI->dwProductVersionLS;

	wsprintfW(sz, L"%d.%d.%d.%d",
		HIWORD(pFFI->dwFileVersionMS), LOWORD(pFFI->dwFileVersionMS),
		HIWORD(pFFI->dwFileVersionLS), LOWORD(pFFI->dwFileVersionLS));
	RepPair(r, T(L"File version"), sz);

	wsprintfW(sz, L"%d.%d.%d.%d",
		HIWORD(pFFI->dwProductVersionMS), LOWORD(pFFI->dwProductVersionMS),
		HIWORD(pFFI->dwProductVersionLS), LOWORD(pFFI->dwProductVersionLS));
	RepPair(r, T(L"Product version"), sz);

	RepPair(r, T(L"File type"), GetFileTypeName(pFFI->dwFileType));

	if (pFFI->dwFileType == VFT_DRV)
	{
		RepPair(r, T(L"File subtype"), GetDriverSubtypeName(pFFI->dwFileSubtype));
	}
	else if (pFFI->dwFileType == VFT_FONT)
	{
		RepPair(r, T(L"File subtype"), GetFontSubtypeName(pFFI->dwFileSubtype));
	}
	else if (pFFI->dwFileType == VFT_VXD)
	{
		wsprintfW(sz, L"0x%04X", (unsigned int) pFFI->dwFileSubtype);
		RepPair(r, T(L"Device ID"), sz);
	}

	const DWORD dwFlags = pFFI->dwFileFlags & pFFI->dwFileFlagsMask;

	if (dwFlags != 0)
	{
		sz[0] = L'\0';

		if (dwFlags & VS_FF_DEBUG)        lstrcatW(sz, L"DEBUG, ");
		if (dwFlags & VS_FF_INFOINFERRED) lstrcatW(sz, L"INFOINFERRED, ");
		if (dwFlags & VS_FF_PATCHED)      lstrcatW(sz, L"PATCHED, ");
		if (dwFlags & VS_FF_PRERELEASE)   lstrcatW(sz, L"PRERELEASE, ");
		if (dwFlags & VS_FF_PRIVATEBUILD) lstrcatW(sz, L"PRIVATEBUILD, ");
		if (dwFlags & VS_FF_SPECIALBUILD) lstrcatW(sz, L"SPECIALBUILD, ");

		const int n = lstrlenW(sz);

		if (n >= 2) sz[n - 2] = L'\0'; // the last ", "

		RepPair(r, T(L"File flags"), sz);
	}

	RepPair(r, T(L"Operating system"), GetOSName(pFFI->dwFileOS));

	if (pFFI->dwFileDateLS | pFFI->dwFileDateMS)
	{
		FILETIME ft;

		ft.dwHighDateTime = pFFI->dwFileDateMS;
		ft.dwLowDateTime  = pFFI->dwFileDateLS;

		FormatFileTimeStr(&ft, sz);

		RepPair(r, T(L"File date"), sz);
	}

	// all the languages of the variable information block

	LANGANDCODEPAGE *pTr = NULL;

	if (VerQueryValueW(pData, L"\\VarFileInfo\\Translation", (LPVOID *) &pTr, &siz) && pTr != NULL &&
		InBuffer(pData, total, pTr, siz))
	{
		const UINT cLang = siz / sizeof(LANGANDCODEPAGE);

		STRBUF sb;

		ZeroBytes(&sb, sizeof(sb));

		for (UINT i = 0; i < cLang; i++)
		{
			wchar_t szLang[96];

			GetLanguageName(pTr[i].wLanguage, szLang, ARRAYSIZE(szLang));

			if (i) SbAppend(&sb, L", ", 2);

			SbAppendStr(&sb, szLang);
		}

		RepPair(r, T(L"Languages"), cLang ? sb.p : T(L"unknown"));

		MFree(sb.p);
	}

	return true;
}

/******************************************************************************
*  Version information: string tables
******************************************************************************/

static const struct KEYVAL
{
	const wchar_t *pszKey;
	const wchar_t *pszLabel;
} KeyVal[] =
{
	// .NET assembly version
	{ L"Assembly Version", L"Assembly version"  },
	{ L"FileVersion",      L"File version"      },
	{ L"ProductVersion",   L"Product version"   },
	{ L"FileDescription",  L"File description"  },
	{ L"InternalName",     L"Internal name"     },
	{ L"OriginalFilename", L"Original filename" },
	{ L"PrivateBuild",     L"Private build"     },
	{ L"SpecialBuild",     L"Special build"     },
	{ L"ProductName",      L"Product name"      },
	{ L"CompanyName",      L"Company name"      },
	// Found in some Adobe products (e.g. the Flash Player installer)
	{ L"CompanyWebsite",   L"Company website"   },
	{ L"LegalCopyright",   L"Legal copyright"   },
	{ L"LegalTrademarks",  L"Legal trademarks"  },
	{ L"Comments",         L"Comments"          }
};

// --- the raw VS_VERSIONINFO structure -------------------------------------
//
//  WORD wLength; WORD wValueLength; WORD wType; WCHAR szKey[]; (padding to
//  DWORD) Value; (padding) Children
//
// Every position is an OFFSET from the beginning of the data, and every check is made
// on offsets and sizes: a pointer is built only after it is known to be inside of the
// data, and inside of the block that contains it. A block never goes beyond the end of
// the block that contains it.

struct RAWBLK
{
	size_t         ofs;     // offset of the block
	size_t         end;     // offset of its end (never beyond the end of the enclosing block)
	size_t         val;     // offset of the value, after the key and the padding (never beyond end)
	WORD           valLen;
	WORD           type;
	const wchar_t *key;     // inside of the block, with its terminating zero
	size_t         keyLen;
};

// The next multiple of 4 ((size_t) -1 if there is none).
static size_t Align4(size_t ofs)
{
	if (ofs > (size_t) -1 - 3) return (size_t) -1;

	return (ofs + 3) & ~(size_t) 3;
}

// The bytes between ofs and limit (0 if ofs is not before limit).
static size_t RoomLeft(size_t limit, size_t ofs)
{
	return ofs < limit ? limit - ofs : 0;
}

// The header of the block that starts at ofs; the block must be inside of [ofs, limit).
static bool ReadBlock(const BYTE *base, size_t limit, size_t ofs, RAWBLK *b)
{
	if (RoomLeft(limit, ofs) < 6) return false;

	const BYTE  *p   = base + ofs;
	const size_t len = Rd16(p);

	b->valLen = Rd16(p + 2);
	b->type   = Rd16(p + 4);

	if (len < 6 || len > limit - ofs) return false;

	b->ofs = ofs;
	b->end = ofs + len;

	const wchar_t *key      = (const wchar_t *) (p + 6);
	const size_t   maxChars = (len - 6) / sizeof(wchar_t);
	size_t         k        = 0;

	while (k < maxChars && key[k]) k++;

	if (k >= maxChars) return false; // no terminating zero inside of the block

	b->key    = key;
	b->keyLen = k;

	const size_t v = Align4(ofs + 6 + (k + 1) * sizeof(wchar_t));

	b->val = v > b->end ? b->end : v;

	return true;
}

// Next String block of a StringTable block; *pos is the offset where it is looked for.
static bool NextString(const BYTE *base, const RAWBLK *tb, size_t *pos, RAWBLK *sb, const wchar_t **pVal, size_t *pValLen)
{
	if (!ReadBlock(base, tb->end, *pos, sb)) return false;

	*pos = Align4(sb->end);

	// The value ends at its terminating zero, inside of the block. When the block says
	// how long the text is (wType 1: a number of characters, and it fits in the block)
	// the value is not longer than that even if there is no zero where it ends: what
	// follows belongs to something else. A length of 0, or one that does not fit, is not
	// trusted (some tools write a number of bytes, or nothing).
	const wchar_t *v    = (const wchar_t *) (base + sb->val);
	size_t         maxC = (sb->end - sb->val) / sizeof(wchar_t);

	if (sb->type == 1 && sb->valLen != 0 && sb->valLen < maxC) maxC = sb->valLen;

	size_t n = 0;

	while (n < maxC && v[n]) n++;

	*pVal    = v;
	*pValLen = n;

	return true;
}

static bool IsKnownKey(const wchar_t *pszKey)
{
	for (size_t i = 0; i < ARRAYSIZE(KeyVal); i++)
	{
		if (lstrcmpiW(pszKey, KeyVal[i].pszKey) == 0) return true;
	}

	return false;
}

static bool AddOneStringTable(REPORT *r, const BYTE *base, const RAWBLK *tb, VERINFO *vi)
{
	WORD wLang;
	WORD wCodePage;

	if (tb->keyLen != 8 || !ParseHex4(tb->key, &wLang) || !ParseHex4(tb->key + 4, &wCodePage))
	{
		return false;
	}

	wchar_t szLang[96];
	wchar_t szTitle[256];

	GetLanguageName(wLang, szLang, ARRAYSIZE(szLang));

	wsprintfW(szTitle, T(L"Strings: %s [%s]"), szLang, tb->key);

	const size_t before = r->n;

	RepSection(r, szTitle, SECT_VERSION);

	RAWBLK         sb;
	size_t         pos;
	const wchar_t *val;
	size_t         valLen;
	size_t         count = 0;

	// the well known keys first, in a fixed order
	for (size_t i = 0; i < ARRAYSIZE(KeyVal); i++)
	{
		pos = tb->val;

		while (NextString(base, tb, &pos, &sb, &val, &valLen))
		{
			if (lstrcmpiW(sb.key, KeyVal[i].pszKey) == 0)
			{
				RepAddEx(r, EK_PAIR, T(KeyVal[i].pszLabel), -1, val, (int) valLen);
				count++;

				if (vi != NULL)
				{
					if      (i == 1) CaptureStr(vi->fileVer,  ARRAYSIZE(vi->fileVer),  val, valLen);
					else if (i == 2) CaptureStr(vi->prodVer,  ARRAYSIZE(vi->prodVer),  val, valLen);
					else if (i == 3) CaptureStr(vi->desc,     ARRAYSIZE(vi->desc),     val, valLen);
					else if (i == 5) CaptureStr(vi->origName, ARRAYSIZE(vi->origName), val, valLen);
					else if (i == 8) CaptureStr(vi->product,  ARRAYSIZE(vi->product),  val, valLen);
					else if (i == 9) CaptureStr(vi->company,  ARRAYSIZE(vi->company),  val, valLen);
				}
			}
		}
	}

	// then everything else, in the order of the file
	pos = tb->val;

	while (NextString(base, tb, &pos, &sb, &val, &valLen))
	{
		if (!IsKnownKey(sb.key))
		{
			RepAddEx(r, EK_PAIR, sb.key, (int) sb.keyLen, val, (int) valLen);
			count++;
		}
	}

	if (!count)
	{
		r->n = before; // nothing in the table: drop the section title
	}

	return count != 0;
}

// Adds all the string tables found in the raw data. Returns their number.
static size_t AddStringTablesRaw(REPORT *r, const void *pData, size_t total, VERINFO *vi)
{
	const BYTE *base = (const BYTE *) pData;
	RAWBLK      root;

	if (!ReadBlock(base, total, 0, &root) || lstrcmpW(root.key, L"VS_VERSION_INFO") != 0)
	{
		return 0;
	}

	size_t tables = 0;

	// the fixed information (binary) is followed by the children
	const size_t room = root.end - root.val;
	size_t       c    = Align4(root.val + (root.valLen < room ? root.valLen : room));

	if (c > root.end) c = root.end;

	while (RoomLeft(root.end, c) >= 6)
	{
		RAWBLK blk;

		if (!ReadBlock(base, root.end, c, &blk)) break;

		if (lstrcmpW(blk.key, L"StringFileInfo") == 0)
		{
			size_t t = blk.val;

			while (RoomLeft(blk.end, t) >= 6)
			{
				RAWBLK tb;

				if (!ReadBlock(base, blk.end, t, &tb)) break;

				if (AddOneStringTable(r, base, &tb, vi)) tables++;

				t = Align4(tb.end);
			}
		}

		c = Align4(blk.end);
	}

	return tables;
}

// "\StringFileInfo\XXXXYYYY" : checks whether such a string table exists
static bool QueryStringTable(const void *pData, wchar_t *pszStringName, WORD wLanguage, WORD wCodePage)
{
	LPVOID p   = NULL;
	UINT   siz = 0;

	HexWord(&pszStringName[16], wLanguage);
	HexWord(&pszStringName[20], wCodePage);
	pszStringName[24] = L'\0';

	return VerQueryValueW(pData, pszStringName, &p, &siz) != FALSE;
}

// Used when the raw data cannot be parsed (e.g. version resources in the old ANSI
// format): looks only for the well known keys, using VerQueryValue.
static void AddKnownStringsFallback(REPORT *r, const void *pData, size_t total)
{
	// The buffer must fit at least this string:
	// \StringFileInfo\12345678\OriginalFilename (+ some spare room)
	wchar_t pszStringName[64];

	lstrcpyW(pszStringName, L"\\StringFileInfo\\");

	bool             bFound = false;
	LANGANDCODEPAGE *pTr    = NULL;
	UINT             siz    = 0;

	if (VerQueryValueW(pData, L"\\VarFileInfo\\Translation", (LPVOID *) &pTr, &siz) && pTr != NULL &&
		InBuffer(pData, total, pTr, siz))
	{
		const UINT cLang = siz / sizeof(LANGANDCODEPAGE);

		for (UINT i = 0; i < cLang && !bFound; i++)
		{
			bFound = QueryStringTable(pData, pszStringName, pTr[i].wLanguage, pTr[i].wCodePage);
		}
	}

	if (!bFound)
	{
		const LANGID wSysLang = GetSystemDefaultLangID();

		const LANGANDCODEPAGE Common[] =
		{
			{ 0x0409,   1252   }, // English (US) and multilingual character set
			{ 0x0409,   0x04B0 }, // English (US) and Unicode character set
			{ wSysLang, (WORD) GetACP() }, // system default language and current ANSI code page
			{ wSysLang, 0x04B0 }, // system default language and Unicode character set
			{ 0x0000,   1252   }, // no language and multilingual character set
			{ 0x0000,   0x04B0 }  // no language and Unicode character set
		};

		for (size_t i = 0; i < ARRAYSIZE(Common) && !bFound; i++)
		{
			bFound = QueryStringTable(pData, pszStringName, Common[i].wLanguage, Common[i].wCodePage);
		}
	}

	if (!bFound) return;

	const size_t before = r->n;

	RepSection(r, T(L"Strings"), SECT_VERSION);

	const size_t start = r->n; // entry count after the title (equal to before if the title could not be added)

	pszStringName[16 + 8] = L'\\';

	for (size_t i = 0; i < ARRAYSIZE(KeyVal); i++)
	{
		wchar_t *pszString = NULL;

		lstrcpyW(&pszStringName[16 + 9], KeyVal[i].pszKey);

		if (VerQueryValueW(pData, pszStringName, (LPVOID *) &pszString, &siz) && pszString != NULL &&
			InBuffer(pData, total, pszString, sizeof(wchar_t)))
		{
			// the text ends at its zero, or at the end of the data
			const size_t room = (total - (size_t) ((const BYTE *) pszString - (const BYTE *) pData)) / sizeof(wchar_t);
			size_t       n    = 0;

			while (n < room && pszString[n]) n++;

			RepAddEx(r, EK_PAIR, T(KeyVal[i].pszLabel), -1, pszString, (int) n);
		}
	}

	// a table without any of the known keys shows nothing: no title alone, and it is not
	// counted as version information by the caller
	if (r->n == start && start == before + 1) r->n = before;
}

/******************************************************************************
*  Executable (PE) information, read directly from the file
******************************************************************************/

struct PEINFO
{
	bool    isPE;
	bool    isDll;
	bool    isSys;
	bool    hasStamp;
	bool    repro;
	bool    managed;
	bool    certTable;   // the header declares a certificate table (where an Authenticode signature is kept)
	WORD    machine;
	WORD    subsystem;
	DWORD   stamp;
	wchar_t target[12];  // short platform target of a .NET assembly
};

struct PESECTION
{
	char  name[9];
	DWORD va;
	DWORD vsize;
	DWORD raw;
	DWORD rawsize;
};

struct PEFILE
{
	HANDLE    h;
	ULONGLONG size;
	DWORD     sizeOfHeaders;
	int       nsec;
	PESECTION sec[96];
};

// reads up to len bytes at the given offset; returns the number of bytes read
static DWORD ReadAtMax(HANDLE h, ULONGLONG ofs, void *buf, DWORD len)
{
	OVERLAPPED ov;
	DWORD      got = 0;

	ZeroBytes(&ov, sizeof(ov));

	ov.Offset     = (DWORD) ofs;
	ov.OffsetHigh = (DWORD) (ofs >> 32);

	if (!ReadFile(h, buf, len, &got, &ov)) return 0;

	return got;
}

static bool ReadAt(HANDLE h, ULONGLONG ofs, void *buf, DWORD len)
{
	return ReadAtMax(h, ofs, buf, len) == len;
}

// The offset in the file of an RVA, and how many bytes are available from there (in the
// section that contains the RVA, and in the file). What is read from that offset has to
// fit in that number of bytes: a structure is not read across the end of a section.
static bool RvaToOffset(const PEFILE *pe, DWORD rva, ULONGLONG *pOfs, DWORD *pAvail)
{
	ULONGLONG ofs   = 0;
	DWORD     avail = 0;
	bool      found = false;

	for (int i = 0; i < pe->nsec && !found; i++)
	{
		const PESECTION *s    = &pe->sec[i];
		const DWORD      span = s->vsize ? s->vsize : s->rawsize;
		const DWORD      size = span < s->rawsize ? span : s->rawsize; // what is in the file

		if (rva >= s->va && rva - s->va < size)
		{
			ofs   = (ULONGLONG) s->raw + (rva - s->va);
			avail = size - (rva - s->va);
			found = true;
		}
	}

	if (!found)
	{
		if (rva >= pe->sizeOfHeaders) return false;

		ofs   = rva;
		avail = pe->sizeOfHeaders - rva;
	}

	if (ofs >= pe->size) return false;

	if (pe->size - ofs < avail) avail = (DWORD) (pe->size - ofs);

	*pOfs   = ofs;
	*pAvail = avail;

	return true;
}

static const wchar_t* GetMachineName(WORD m)
{
	switch (m)
	{
	case 0x014C: return L"x86 (Intel 386)";
	case 0x8664: return L"x64 (AMD64)";
	case 0xAA64: return L"ARM64";
	case 0xA641: return L"ARM64EC";
	case 0xA64E: return L"ARM64X";
	case 0x01C0: return L"ARM";
	case 0x01C4: return L"ARM Thumb-2";
	case 0x0200: return L"Itanium (IA-64)";
	case 0x0EBC: return L"EFI byte code";
	case 0x5032: return L"RISC-V 32";
	case 0x5064: return L"RISC-V 64";
	case 0x0000: return L"any / unknown";
	}
	return T(L"unknown");
}

static const wchar_t* GetSubsystemName(WORD s)
{
	switch (s)
	{
	case 1:  return L"Native (no subsystem)";
	case 2:  return L"Windows GUI";
	case 3:  return L"Windows console";
	case 5:  return L"OS/2 console";
	case 7:  return L"POSIX console";
	case 9:  return L"Windows CE GUI";
	case 10: return L"EFI application";
	case 11: return L"EFI boot service driver";
	case 12: return L"EFI runtime driver";
	case 13: return L"EFI ROM";
	case 14: return L"Xbox";
	case 16: return L"Windows boot application";
	}
	return T(L"unknown");
}

static const wchar_t* GetOsVersionName(WORD maj, WORD min)
{
	if (maj == 10 && min == 0) return L"Windows 10 / 11";

	if (maj == 6)
	{
		switch (min)
		{
		case 0: return L"Windows Vista / Server 2008";
		case 1: return L"Windows 7 / Server 2008 R2";
		case 2: return L"Windows 8 / Server 2012";
		case 3: return L"Windows 8.1 / Server 2012 R2";
		}
	}

	if (maj == 5)
	{
		switch (min)
		{
		case 0: return L"Windows 2000";
		case 1: return L"Windows XP";
		case 2: return L"Windows XP x64 / Server 2003";
		}
	}

	if (maj == 4 && min == 0) return L"Windows NT 4.0 / 95";
	if (maj == 3 && min == 51) return L"Windows NT 3.51";
	if (maj == 3 && min == 50) return L"Windows NT 3.5";
	if (maj == 3 && min == 10) return L"Windows NT 3.1";

	return NULL;
}

// Unix time (seconds since 1970, UTC) -> text
static void FormatUnixTime(DWORD ts, wchar_t *out) // out: at least 128 characters
{
	const unsigned long long t = 116444736000000000ULL + (unsigned long long) ts * 10000000ULL;
	FILETIME   ft;
	SYSTEMTIME st;

	ft.dwLowDateTime  = (DWORD) t;
	ft.dwHighDateTime = (DWORD) (t >> 32);

	if (FileTimeToSystemTime(&ft, &st))
	{
		wsprintfW(out, L"%02d/%02d/%d  %02d:%02d:%02d UTC", st.wDay, st.wMonth, st.wYear, st.wHour, st.wMinute, st.wSecond);
	}
	else
	{
		lstrcpyW(out, T(L"invalid"));
	}
}

static void AddJoined(STRBUF *sb, const wchar_t *item)
{
	if (sb->len) SbAppend(sb, L", ", 2);

	SbAppendStr(sb, item);
}

// .NET: IMAGE_COR20_HEADER and the metadata root
static void AddManagedSection(REPORT *r, const PEFILE *pe, bool pe64, WORD machine, DWORD clrRva, PEINFO *pi)
{
	ULONGLONG ofs;
	DWORD     avail;
	BYTE      cor[72];

	// the whole header has to be available at that RVA (in the file and in one section)
	if (!RvaToOffset(pe, clrRva, &ofs, &avail) || avail < sizeof(cor) || !ReadAt(pe->h, ofs, cor, sizeof(cor))) return;

	const DWORD cb = Rd32(cor);

	if (cb < 48) return;

	const WORD  major   = Rd16(cor + 4);
	const WORD  minor   = Rd16(cor + 6);
	const DWORD mdRva   = Rd32(cor + 8);
	const DWORD mdSize  = Rd32(cor + 12);
	const DWORD flags   = Rd32(cor + 16);
	wchar_t     sz[160];

	RepSection(r, T(L".NET assembly"), SECT_NET);

	// version string of the runtime, from the metadata root: "BSJB", 2+2+4 bytes, length, string
	if (mdSize >= 20 && RvaToOffset(pe, mdRva, &ofs, &avail))
	{
		BYTE   md[272];
		DWORD  want = sizeof(md);

		// no more than the metadata declares and no more than the section has at that RVA
		if (want > mdSize) want = mdSize;
		if (want > avail)  want = avail;

		DWORD  got = ReadAtMax(pe->h, ofs, md, want);

		if (got >= 20 && Rd32(md) == 0x424A5342)
		{
			DWORD len = Rd32(md + 12);

			if (len > got - 16) len = got - 16;
			if (len > 100)      len = 100;

			size_t n = 0;

			while (n < len && md[16 + n] && n < ARRAYSIZE(sz) - 1)
			{
				sz[n] = md[16 + n] < 0x80 ? (wchar_t) md[16 + n] : L'?';
				n++;
			}

			sz[n] = L'\0';

			RepPair(r, T(L"Runtime version"), sz);
		}
	}

	wsprintfW(sz, L"%d.%d", (int) major, (int) minor);
	RepPair(r, T(L"CLR header"), sz);

	const wchar_t *pszTarget;

	if (pe64)                           pszTarget = machine == 0x8664 ? L"x64" : (machine == 0xAA64 ? L"ARM64" : L"64-bit");
	else if (flags & 0x00000002)        pszTarget = T(L"x86 (32-bit required)");
	else if (flags & 0x00020000)        pszTarget = T(L"Any CPU (32-bit preferred)");
	else                                pszTarget = T(L"Any CPU");

	RepPair(r, T(L"Platform target"), pszTarget);

	pi->managed = true;

	if (pe64)                    lstrcpyW(pi->target, machine == 0x8664 ? L"x64" : (machine == 0xAA64 ? L"ARM64" : L"64-bit"));
	else if (flags & 0x00000002) lstrcpyW(pi->target, L"x86");
	else if (flags & 0x00020000) lstrcpyW(pi->target, L"AnyCPU/32");
	else                         lstrcpyW(pi->target, L"AnyCPU");
	RepPair(r, T(L"IL only"), (flags & 0x00000001) ? T(L"yes") : T(L"no (contains native code)"));
	RepPair(r, T(L"Strong name signed"), (flags & 0x00000008) ? T(L"yes") : T(L"no"));
}

static void AddPEFromHandle(REPORT *r, HANDLE h, ULONGLONG fsize, PEINFO *pi)
{
	BYTE dos[64];

	if (fsize < sizeof(dos) || !ReadAt(h, 0, dos, sizeof(dos)) || dos[0] != 'M' || dos[1] != 'Z') return;

	const DWORD lfanew = Rd32(dos + 60);
	BYTE        sig[24];

	if (lfanew == 0 || (ULONGLONG) lfanew + sizeof(sig) > fsize || !ReadAt(h, lfanew, sig, sizeof(sig)))
	{
		RepSection(r, T(L"Executable"), SECT_PE);
		RepPair(r, T(L"Format"), T(L"MS-DOS executable (MZ)"));
		return;
	}

	if (sig[0] == 'N' && sig[1] == 'E')
	{
		RepSection(r, T(L"Executable"), SECT_PE);
		RepPair(r, T(L"Format"), T(L"Windows 16-bit executable (NE)"));
		return;
	}

	if (sig[0] == 'L' && (sig[1] == 'E' || sig[1] == 'X'))
	{
		RepSection(r, T(L"Executable"), SECT_PE);
		RepPair(r, T(L"Format"), T(L"Virtual device driver or OS/2 executable (LE/LX)"));
		return;
	}

	if (sig[0] != 'P' || sig[1] != 'E' || sig[2] != 0 || sig[3] != 0)
	{
		RepSection(r, T(L"Executable"), SECT_PE);
		RepPair(r, T(L"Format"), T(L"MS-DOS executable (MZ)"));
		return;
	}

	const WORD  machine = Rd16(sig + 4);
	const WORD  nsec    = Rd16(sig + 6);
	const DWORD stamp   = Rd32(sig + 8);
	const WORD  sizeOpt = Rd16(sig + 20);
	const WORD  chars   = Rd16(sig + 22);

	pi->isPE     = true;
	pi->isDll    = (chars & 0x2000) != 0;
	pi->isSys    = (chars & 0x1000) != 0;
	pi->machine  = machine;
	pi->stamp    = stamp;
	pi->hasStamp = stamp != 0;

	RepSection(r, T(L"Executable (PE)"), SECT_PE);

	if (nsec > 96 || sizeOpt < 72 || sizeOpt > 4096)
	{
		RepPair(r, T(L"Format"), T(L"PE (invalid or unsupported header)"));
		return;
	}

	const DWORD total = (DWORD) sizeOpt + (DWORD) nsec * 40;
	BYTE       *hdr   = (BYTE *) MAlloc(total);

	if (hdr == NULL) return;

	if (!ReadAt(h, (ULONGLONG) lfanew + sizeof(sig), hdr, total))
	{
		MFree(hdr);
		RepPair(r, T(L"Format"), T(L"PE (truncated header)"));
		return;
	}

	const WORD magic = Rd16(hdr);

	if (magic != 0x10B && magic != 0x20B)
	{
		MFree(hdr);
		RepPair(r, T(L"Format"), T(L"PE (unknown optional header)"));
		return;
	}

	const bool   pe64    = magic == 0x20B;
	const size_t dirBase = pe64 ? 112 : 96;
	DWORD        numDirs = sizeOpt >= dirBase ? Rd32(hdr + (pe64 ? 108 : 92)) : 0;
	const DWORD  maxDirs = sizeOpt > dirBase ? (DWORD) ((sizeOpt - dirBase) / 8) : 0;

	if (numDirs > maxDirs) numDirs = maxDirs;
	if (numDirs > 16)      numDirs = 16;

	const WORD  osMaj    = Rd16(hdr + 40);
	const WORD  osMin    = Rd16(hdr + 42);
	const WORD  imgMaj   = Rd16(hdr + 44);
	const WORD  imgMin   = Rd16(hdr + 46);
	const WORD  subMaj   = Rd16(hdr + 48);
	const WORD  subMin   = Rd16(hdr + 50);
	const WORD  subsys   = Rd16(hdr + 68);

	pi->subsystem = subsys;
	const WORD  dllChars = Rd16(hdr + 70);

	PEFILE *pe = (PEFILE *) MAlloc(sizeof(PEFILE));

	if (pe == NULL)
	{
		MFree(hdr);
		return;
	}

	pe->h             = h;
	pe->size          = fsize;
	pe->sizeOfHeaders = Rd32(hdr + 60);
	pe->nsec          = nsec;

	for (int i = 0; i < nsec; i++)
	{
		const BYTE *s = hdr + sizeOpt + i * 40;

		for (int k = 0; k < 8; k++)
		{
			const char c = (char) s[k];

			pe->sec[i].name[k] = (c >= 0x20 && c < 0x7F) ? c : (c ? '?' : '\0');
		}

		pe->sec[i].name[8] = '\0';
		pe->sec[i].vsize   = Rd32(s + 8);
		pe->sec[i].va      = Rd32(s + 12);
		pe->sec[i].rawsize = Rd32(s + 16);
		pe->sec[i].raw     = Rd32(s + 20);
	}

	DWORD dirRva[16];
	DWORD dirSize[16];

	for (DWORD i = 0; i < 16; i++)
	{
		dirRva[i]  = i < numDirs ? Rd32(hdr + dirBase + i * 8)     : 0;
		dirSize[i] = i < numDirs ? Rd32(hdr + dirBase + i * 8 + 4) : 0;
	}

	// Directory 4 is the certificate table, the place of the Authenticode signature (its
	// "address" is a position in the file, not an RVA). The signature check uses it to tell
	// a file that is not signed from a file whose signature cannot be read.
	pi->certTable = dirRva[4] != 0 && dirSize[4] != 0;

	wchar_t sz[320];

	RepPair(r, T(L"Format"), pe64 ? L"PE32+ (64-bit)" : L"PE32 (32-bit)");

	if (chars & 0x2000)       RepPair(r, T(L"Type"), L"DLL");
	else if (chars & 0x1000)  RepPair(r, T(L"Type"), T(L"System file (driver)"));
	else                      RepPair(r, T(L"Type"), T(L"Executable"));

	RepPair(r, T(L"Machine"), GetMachineName(machine));

	wsprintfW(sz, T(L"%s, version %d.%d"), GetSubsystemName(subsys), (int) subMaj, (int) subMin);
	RepPair(r, T(L"Subsystem"), sz);

	const wchar_t *pszOs = GetOsVersionName(osMaj, osMin);

	if (pszOs != NULL) wsprintfW(sz, L"%d.%d (%s)", (int) osMaj, (int) osMin, pszOs);
	else               wsprintfW(sz, L"%d.%d", (int) osMaj, (int) osMin);

	// MajorOperatingSystemVersion.MinorOperatingSystemVersion of the optional header: it is
	// the version that the file declares, not the minimum one that is really needed to run it
	RepPair(r, T(L"OS version (PE header)"), sz);

	if (imgMaj || imgMin)
	{
		wsprintfW(sz, L"%d.%d", (int) imgMaj, (int) imgMin);
		RepPair(r, T(L"Image version"), sz);
	}

	wsprintfW(sz, L"%d.%d", (int) hdr[2], (int) hdr[3]);
	RepPair(r, T(L"Linker version"), sz);

	if (!pe64)
	{
		RepPair(r, T(L"Large address aware"), (chars & 0x0020) ? T(L"yes") : T(L"no (limited to 2 GB)"));
	}

	// debug directory: PDB path, deterministic builds, embedded PDB

	bool      bRepro    = false;
	bool      bEmbedPdb = false;
	wchar_t   szPdb[520];
	wchar_t   szPdbId[96];

	szPdb[0]   = L'\0';
	szPdbId[0] = L'\0';

	ULONGLONG ofs;
	DWORD     avail = 0;

	if (dirRva[6] && dirSize[6] >= 28 && RvaToOffset(pe, dirRva[6], &ofs, &avail))
	{
		DWORD count = dirSize[6] / 28;

		if (count > 32)         count = 32;
		if (count > avail / 28) count = avail / 28; // only the entries that are in the section

		BYTE *dd = count ? (BYTE *) MAlloc(count * 28) : NULL;

		if (dd != NULL)
		{
			if (ReadAt(h, ofs, dd, count * 28))
			{
				for (DWORD i = 0; i < count; i++)
				{
					const BYTE *e      = dd + i * 28;
					const DWORD type   = Rd32(e + 12);
					const DWORD cbData = Rd32(e + 16);
					const DWORD ptrRaw = Rd32(e + 24);

					if (type == 16) bRepro = true;
					if (type == 17) bEmbedPdb = true;

					if (type == 2 && !szPdb[0] && cbData >= 25 && cbData <= 1024)
					{
						BYTE cv[1024 + 8];

						ZeroBytes(cv, sizeof(cv));

						if (ReadAt(h, ptrRaw, cv, cbData) && Rd32(cv) == 0x53445352) // "RSDS"
						{
							const BYTE *g = cv + 4;

							wsprintfW(szPdbId, L"{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}, age %u",
								(unsigned) Rd32(g), (unsigned) Rd16(g + 4), (unsigned) Rd16(g + 6),
								(unsigned) g[8], (unsigned) g[9], (unsigned) g[10], (unsigned) g[11],
								(unsigned) g[12], (unsigned) g[13], (unsigned) g[14], (unsigned) g[15],
								(unsigned) Rd32(cv + 20));

							const char *path = (const char *) (cv + 24);
							int         len  = 0;

							while ((DWORD) (24 + len) < cbData && path[len]) len++;

							int n = MultiByteToWideChar(CP_UTF8, 0, path, len, szPdb, ARRAYSIZE(szPdb) - 1);

							szPdb[n > 0 ? n : 0] = L'\0';
						}
					}
				}
			}

			MFree(dd);
		}
	}

	pi->repro = bRepro;

	if (stamp == 0)
	{
		lstrcpyW(sz, T(L"not set"));
	}
	else
	{
		FormatUnixTime(stamp, sz);

		if (bRepro) lstrcatW(sz, T(L"  (deterministic build: not a real date)"));
	}

	RepPair(r, T(L"Compiled"), sz);

	// mitigations

	STRBUF on;
	STRBUF off;

	ZeroBytes(&on, sizeof(on));
	ZeroBytes(&off, sizeof(off));

	AddJoined((dllChars & 0x0040) ? &on : &off, L"ASLR");

	if (pe64) AddJoined((dllChars & 0x0020) ? &on : &off, L"High-entropy ASLR");

	AddJoined((dllChars & 0x0100) ? &on : &off, L"DEP");
	AddJoined((dllChars & 0x4000) ? &on : &off, L"Control Flow Guard");

	if (dllChars & 0x0080) AddJoined(&on, L"Forced integrity");
	if (dllChars & 0x1000) AddJoined(&on, L"AppContainer");

	if (on.len)  RepPair(r, T(L"Protections"), on.p);
	if (off.len) RepPair(r, T(L"Not enabled"), off.p);

	MFree(on.p);
	MFree(off.p);

	// sections

	STRBUF sb;

	ZeroBytes(&sb, sizeof(sb));

	wsprintfW(sz, L"%d: ", (int) nsec);
	SbAppendStr(&sb, sz);

	for (int i = 0; i < nsec && i < 12; i++)
	{
		wchar_t name[9];

		for (int k = 0; k < 9; k++) name[k] = (wchar_t) (unsigned char) pe->sec[i].name[k];

		if (i) SbAppend(&sb, L" ", 1);

		SbAppendStr(&sb, name);
	}

	if (nsec > 12) SbAppend(&sb, L" ...", 4);

	RepPair(r, T(L"Sections"), sb.p);

	MFree(sb.p);

	if (szPdb[0])
	{
		RepPair(r, T(L"PDB path"), szPdb);
		RepPair(r, T(L"PDB id"), szPdbId);
	}

	if (bEmbedPdb) RepPair(r, T(L"Embedded PDB"), T(L"yes (portable PDB inside of the file)"));

	// .NET assemblies

	if (dirRva[14] && dirSize[14] >= 48)
	{
		AddManagedSection(r, pe, pe64, machine, dirRva[14], pi);
	}

	MFree(pe);
	MFree(hdr);
}

static void AddPESections(REPORT *r, const wchar_t *szFilePath, ULONGLONG fsize, PEINFO *pi)
{
	HANDLE h = CreateFileW(szFilePath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_RANDOM_ACCESS, NULL);

	if (h == INVALID_HANDLE_VALUE) return;

	AddPEFromHandle(r, h, fsize, pi);

	CloseHandle(h);
}

/******************************************************************************
*  Consistency checks of the version information
******************************************************************************/

// "1.2.3.4", "1, 2, 3, 4", "6.1.7601.17514 (win7sp1_rtm...)" -> numbers
// A text with more than 4 numeric components ("1.2.3.4.5") is not a version of the
// kind that the numeric fields can hold, and it is refused: comparing only its first 4
// numbers could show "OK" for a text that says something else.
static bool ParseVersionNumbers(const wchar_t *s, DWORD out[4])
{
	int cnt = 0;

	for (int i = 0; i < 4; i++) out[i] = 0;

	while (*s == L' ') s++;

	if (*s < L'0' || *s > L'9') return false;

	while (cnt < 4 && *s >= L'0' && *s <= L'9')
	{
		DWORD v = 0;

		while (*s >= L'0' && *s <= L'9')
		{
			// v <= 0xFFFFFF here, so v * 10 + 9 always fits in 32 bits: it cannot overflow
			v = v * 10 + (DWORD) (*s - L'0');

			if (v > 0xFFFFFF) v = 0xFFFFFF;

			s++;
		}

		out[cnt++] = v;

		const wchar_t *t = s;

		if (*t == L'.' || *t == L',')
		{
			t++;

			while (*t == L' ') t++;

			if (*t >= L'0' && *t <= L'9')
			{
				if (cnt == 4) return false; // a fifth number

				s = t;
				continue;
			}
		}

		break;
	}

	return cnt > 0;
}

static void CheckVersionPair(REPORT *r, const wchar_t *label, DWORD ms, DWORD ls, const wchar_t *text)
{
	DWORD n[4];

	if (!text[0] || !ParseVersionNumbers(text, n)) return;

	const DWORD f[4] = { HIWORD(ms), LOWORD(ms), HIWORD(ls), LOWORD(ls) };

	wchar_t sz[192];

	if (n[0] == f[0] && n[1] == f[1] && n[2] == f[2] && n[3] == f[3])
	{
		wsprintfW(sz, T(L"OK, numeric and text agree (%d.%d.%d.%d)"), (int) f[0], (int) f[1], (int) f[2], (int) f[3]);
		RepPair(r, label, sz);

		return;
	}

	wsprintfW(sz, T(L"MISMATCH: numeric %d.%d.%d.%d, text \""), (int) f[0], (int) f[1], (int) f[2], (int) f[3]);

	STRBUF sb;

	ZeroBytes(&sb, sizeof(sb));

	SbAppendStr(&sb, sz);
	SbAppendStr(&sb, text);
	SbAppend(&sb, L"\"", 1);

	RepPair(r, label, sb.p);

	MFree(sb.p);
}

static void AddChecks(REPORT *r, const VERINFO *vi, const wchar_t *szFileName)
{
	const size_t before = r->n;

	RepSection(r, T(L"Checks"), SECT_CHECKS);

	if (vi->hasFixed)
	{
		CheckVersionPair(r, T(L"File version"),    vi->fvMS, vi->fvLS, vi->fileVer);
		CheckVersionPair(r, T(L"Product version"), vi->pvMS, vi->pvLS, vi->prodVer);
	}

	if (vi->origName[0])
	{
		if (lstrcmpiW(vi->origName, szFileName) == 0)
		{
			RepPair(r, T(L"Original name"), T(L"OK, same as the file name"));
		}
		else
		{
			STRBUF sb;

			ZeroBytes(&sb, sizeof(sb));

			SbAppendStr(&sb, T(L"DIFFERS: original \""));
			SbAppendStr(&sb, vi->origName);
			SbAppendStr(&sb, T(L"\", the file is named \""));
			SbAppendStr(&sb, szFileName);
			SbAppend(&sb, L"\"", 1);

			RepPair(r, T(L"Original name"), sb.p);

			MFree(sb.p);
		}
	}

	if (r->n == before + 1)
	{
		r->n = before; // no check could be done: drop the section title
	}
}

/******************************************************************************
*  Parsing helpers for the manifest, the signature and the hashes (no Windows API)
******************************************************************************/

static bool IsBlank(wchar_t c)
{
	return c == L' ' || c == L'\t' || c == L'\r' || c == L'\n';
}

// does p start with s ?
static bool StartsWithAt(const wchar_t *p, const wchar_t *s)
{
	while (*s)
	{
		if (*p++ != *s++) return false;
	}

	return true;
}

static bool StrEqA(const char *a, const char *b)
{
	while (*a && *a == *b) { a++; b++; }

	return *a == *b;
}

static wchar_t LowerAscii(wchar_t c)
{
	return (c >= L'A' && c <= L'Z') ? (wchar_t) (c + 32) : c;
}

static bool EqualsNoCase(const wchar_t *a, const wchar_t *b)
{
	while (*a && LowerAscii(*a) == LowerAscii(*b)) { a++; b++; }

	return *a == *b;
}

// p points after the '<': returns the closing '>' (quotes are respected)
static const wchar_t *FindTagEnd(const wchar_t *p)
{
	wchar_t quote = 0;

	for (; *p; p++)
	{
		if (quote)
		{
			if (*p == quote) quote = 0;
		}
		else if (*p == L'"' || *p == L'\'')
		{
			quote = *p;
		}
		else if (*p == L'>')
		{
			return p;
		}
	}

	return NULL;
}

// Finds the first element with the given local name (a namespace prefix is accepted).
// *pStart is the '<', *pEnd the closing '>' of the start tag.
static bool FindElement(const wchar_t *from, const wchar_t *name, const wchar_t **pStart, const wchar_t **pEnd)
{
	const size_t   nlen = (size_t) lstrlenW(name);
	const wchar_t *p    = from;

	while (*p)
	{
		if (p[0] == L'<' && p[1] == L'!' && p[2] == L'-' && p[3] == L'-')
		{
			// a comment
			p += 4;

			while (*p && !(p[0] == L'-' && p[1] == L'-' && p[2] == L'>')) p++;

			if (*p) p += 3;

			continue;
		}

		if (p[0] == L'<' && p[1] != L'/' && p[1] != L'!' && p[1] != L'?')
		{
			const wchar_t *q     = p + 1;
			const wchar_t *local = q;

			while (*q && !IsBlank(*q) && *q != L'>' && *q != L'/')
			{
				if (*q == L':') local = q + 1;

				q++;
			}

			if ((size_t) (q - local) == nlen && StartsWithAt(local, name))
			{
				const wchar_t *e = FindTagEnd(q);

				if (e == NULL) return false;

				*pStart = p;
				*pEnd   = e;

				return true;
			}
		}

		p++;
	}

	return false;
}

// value of an attribute of the start tag [ts, te]
static bool GetAttr(const wchar_t *ts, const wchar_t *te, const wchar_t *attr, wchar_t *out, size_t cap)
{
	const size_t alen = (size_t) lstrlenW(attr);

	out[0] = L'\0';

	for (const wchar_t *p = ts + 1; p + alen < te; p++)
	{
		if (!IsBlank(p[-1]) || !StartsWithAt(p, attr)) continue;

		const wchar_t *q = p + alen;

		while (IsBlank(*q)) q++;

		if (*q != L'=') continue;

		q++;

		while (IsBlank(*q)) q++;

		if (*q != L'"' && *q != L'\'') continue;

		const wchar_t quote = *q++;
		size_t        n     = 0;

		while (*q && *q != quote)
		{
			if (n + 1 < cap) out[n++] = *q;

			q++;
		}

		out[n] = L'\0';

		return true;
	}

	return false;
}

// text of an element (the start tag ends at te)
static void GetElementText(const wchar_t *te, wchar_t *out, size_t cap)
{
	out[0] = L'\0';

	if (te[-1] == L'/') return; // <element/>

	const wchar_t *p = te + 1;
	size_t         n = 0;

	while (IsBlank(*p)) p++;

	while (*p && *p != L'<')
	{
		if (n + 1 < cap) out[n++] = *p;

		p++;
	}

	while (n && IsBlank(out[n - 1])) n--;

	out[n] = L'\0';
}

static const wchar_t *GetSupportedOsName(const wchar_t *id)
{
	static const struct
	{
		const wchar_t *guid;
		const wchar_t *name;
	} Os[] =
	{
		{ L"{e2011457-1546-43c5-a5fe-008deee3d3f0}", L"Vista"   },
		{ L"{35138b9a-5d96-4fbd-8e2d-a2440225f93a}", L"7"       },
		{ L"{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}", L"8"       },
		{ L"{1f676c76-80e1-4239-95bb-83d0f6d0da78}", L"8.1"     },
		{ L"{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}", L"10/11"   }
	};

	for (size_t i = 0; i < ARRAYSIZE(Os); i++)
	{
		if (EqualsNoCase(id, Os[i].guid)) return Os[i].name;
	}

	return NULL;
}

static const wchar_t *GetExecutionLevelText(const wchar_t *level)
{
	if (EqualsNoCase(level, L"asInvoker"))            return T(L"asInvoker (runs with the rights of the caller)");
	if (EqualsNoCase(level, L"highestAvailable"))     return T(L"highestAvailable (elevates if the user can)");
	if (EqualsNoCase(level, L"requireAdministrator")) return T(L"requireAdministrator (always asks for elevation)");

	return level;
}

// Adds the interesting parts of an application manifest to the report
static void AddManifestInfo(REPORT *r, const wchar_t *xml, bool bDll)
{
	const wchar_t *ts;
	const wchar_t *te;
	wchar_t        a[160];
	wchar_t        b[160];
	wchar_t        c[64];
	const size_t   before = r->n;

	// identity of the application (the first one, unless it belongs to a dependency)

	const wchar_t *depTs  = NULL;
	const wchar_t *depTe  = NULL;
	const bool     hasDep = FindElement(xml, L"dependentAssembly", &depTs, &depTe);

	if (FindElement(xml, L"assemblyIdentity", &ts, &te) && (!hasDep || ts < depTs))
	{
		GetAttr(ts, te, L"name", a, ARRAYSIZE(a));
		GetAttr(ts, te, L"version", b, ARRAYSIZE(b));
		GetAttr(ts, te, L"processorArchitecture", c, ARRAYSIZE(c));

		STRBUF sb;

		ZeroBytes(&sb, sizeof(sb));

		SbAppendStr(&sb, a);

		if (b[0]) { SbAppend(&sb, L"  ", 2); SbAppendStr(&sb, b); }
		if (c[0]) { SbAppend(&sb, L"  (", 3); SbAppendStr(&sb, c); SbAppend(&sb, L")", 1); }

		RepPair(r, T(L"Identity"), sb.p);

		MFree(sb.p);
	}

	// execution level

	if (FindElement(xml, L"requestedExecutionLevel", &ts, &te))
	{
		GetAttr(ts, te, L"level", a, ARRAYSIZE(a));

		RepPair(r, T(L"Execution level"), a[0] ? GetExecutionLevelText(a) : T(L"not specified"));

		if (GetAttr(ts, te, L"uiAccess", b, ARRAYSIZE(b)) && EqualsNoCase(b, L"true"))
		{
			RepPair(r, T(L"UI access"), T(L"yes (can drive the UI of elevated windows)"));
		}
	}
	else if (!bDll)
	{
		RepPair(r, T(L"Execution level"), T(L"not specified"));
	}

	// DPI

	STRBUF dpi;

	ZeroBytes(&dpi, sizeof(dpi));

	if (FindElement(xml, L"dpiAwareness", &ts, &te))
	{
		GetElementText(te, a, ARRAYSIZE(a));

		SbAppendStr(&dpi, L"dpiAwareness: ");
		SbAppendStr(&dpi, a);
	}

	if (FindElement(xml, L"dpiAware", &ts, &te))
	{
		GetElementText(te, a, ARRAYSIZE(a));

		if (dpi.len) SbAppendStr(&dpi, L";  ");

		SbAppendStr(&dpi, L"dpiAware: ");
		SbAppendStr(&dpi, a);
	}

	if (dpi.len) RepPair(r, T(L"DPI awareness"), dpi.p);

	MFree(dpi.p);

	// other Windows settings

	if (FindElement(xml, L"longPathAware", &ts, &te))
	{
		GetElementText(te, a, ARRAYSIZE(a));
		RepPair(r, T(L"Long paths"), a);
	}

	if (FindElement(xml, L"activeCodePage", &ts, &te))
	{
		GetElementText(te, a, ARRAYSIZE(a));
		RepPair(r, T(L"Active code page"), a);
	}

	if (FindElement(xml, L"autoElevate", &ts, &te))
	{
		GetElementText(te, a, ARRAYSIZE(a));
		RepPair(r, T(L"Auto elevate"), a);
	}

	static const wchar_t *const Other[] =
	{
		L"disableTheming", L"disableWindowFiltering", L"gdiScaling", L"heapType",
		L"highResolutionScrollingAware", L"printerDriverIsolation", L"ultraHighResolutionScrollingAware"
	};

	STRBUF other;

	ZeroBytes(&other, sizeof(other));

	for (size_t i = 0; i < ARRAYSIZE(Other); i++)
	{
		if (FindElement(xml, Other[i], &ts, &te))
		{
			GetElementText(te, a, ARRAYSIZE(a));

			if (other.len) SbAppendStr(&other, L", ");

			SbAppendStr(&other, Other[i]);
			SbAppend(&other, L"=", 1);
			SbAppendStr(&other, a);
		}
	}

	if (other.len) RepPair(r, T(L"Other settings"), other.p);

	MFree(other.p);

	// supported operating systems

	STRBUF os;

	ZeroBytes(&os, sizeof(os));

	for (const wchar_t *from = xml; FindElement(from, L"supportedOS", &ts, &te); from = te + 1)
	{
		if (GetAttr(ts, te, L"Id", a, ARRAYSIZE(a)))
		{
			const wchar_t *name = GetSupportedOsName(a);

			if (os.len) SbAppendStr(&os, L", ");

			SbAppendStr(&os, name != NULL ? name : a);
		}
	}

	if (os.len) RepPair(r, T(L"Supported OS"), os.p);

	MFree(os.p);

	// dependencies

	int nDep = 0;

	for (const wchar_t *from = xml; nDep < 8 && FindElement(from, L"dependentAssembly", &ts, &te); from = te + 1)
	{
		const wchar_t *is;
		const wchar_t *ie;

		if (FindElement(te, L"assemblyIdentity", &is, &ie))
		{
			GetAttr(is, ie, L"name", a, ARRAYSIZE(a));
			GetAttr(is, ie, L"version", b, ARRAYSIZE(b));

			STRBUF sb;

			ZeroBytes(&sb, sizeof(sb));

			SbAppendStr(&sb, a);

			if (b[0]) { SbAppend(&sb, L"  ", 2); SbAppendStr(&sb, b); }

			RepPair(r, T(L"Dependency"), sb.p);

			MFree(sb.p);

			nDep++;
		}
	}

	if (r->n == before)
	{
		RepText(r, T(L"Manifest present, but without known elements"));
	}
}

// --- signature helpers -------------------------------------------------------

static const wchar_t *DigestAlgName(const char *oid)
{
	if (oid == NULL) return T(L"unknown");

	if (StrEqA(oid, "1.2.840.113549.2.5"))        return L"MD5";
	if (StrEqA(oid, "1.3.14.3.2.26"))             return L"SHA-1";
	if (StrEqA(oid, "2.16.840.1.101.3.4.2.1"))    return L"SHA-256";
	if (StrEqA(oid, "2.16.840.1.101.3.4.2.2"))    return L"SHA-384";
	if (StrEqA(oid, "2.16.840.1.101.3.4.2.3"))    return L"SHA-512";

	return T(L"unknown");
}

// DER: reads tag + length at p; returns the size of the header and of the content
static bool DerRead(const BYTE *p, size_t n, size_t *pHdr, size_t *pLen)
{
	if (n < 2) return false;

	size_t i   = 1;
	size_t len = p[i++];

	if (len & 0x80)
	{
		const size_t cnt = len & 0x7F;

		if (cnt == 0 || cnt > 4 || i + cnt > n) return false;

		len = 0;

		for (size_t k = 0; k < cnt; k++) len = (len << 8) | p[i++];
	}

	if (len > n - i) return false;

	*pHdr = i;
	*pLen = len;

	return true;
}

// TSTInfo ::= SEQUENCE { version, policy, messageImprint, serialNumber, genTime, ... }
// out: at least 40 characters
static bool FindGenTime(const BYTE *p, size_t n, wchar_t *out)
{
	size_t hdr;
	size_t len;

	if (n < 2 || p[0] != 0x30 || !DerRead(p, n, &hdr, &len)) return false;

	p += hdr;
	n  = len;

	for (int idx = 0; idx < 8 && n >= 2; idx++)
	{
		size_t h;
		size_t l;

		if (!DerRead(p, n, &h, &l)) return false;

		if (p[0] == 0x18) // GeneralizedTime: YYYYMMDDHHMMSS[.fff]Z
		{
			if (l < 14) return false;

			const BYTE *t = p + h;
			int         v[7];

			for (int k = 0; k < 14; k++)
			{
				if (t[k] < '0' || t[k] > '9') return false;
			}

			v[0] = (t[0] - '0') * 1000 + (t[1] - '0') * 100 + (t[2] - '0') * 10 + (t[3] - '0');
			v[1] = (t[4] - '0') * 10 + (t[5] - '0');
			v[2] = (t[6] - '0') * 10 + (t[7] - '0');
			v[3] = (t[8] - '0') * 10 + (t[9] - '0');
			v[4] = (t[10] - '0') * 10 + (t[11] - '0');
			v[5] = (t[12] - '0') * 10 + (t[13] - '0');

			wsprintfW(out, L"%02d/%02d/%d  %02d:%02d:%02d UTC", v[2], v[1], v[0], v[3], v[4], v[5]);

			return true;
		}

		p += h + l;
		n -= h + l;
	}

	return false;
}

// --- hash helpers -------------------------------------------------------------

static DWORD g_CrcTable[256];

static void CrcInit()
{
	for (DWORD i = 0; i < 256; i++)
	{
		DWORD c = i;

		for (int k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320UL ^ (c >> 1)) : (c >> 1);

		g_CrcTable[i] = c;
	}
}

// crc is the running value, starting from 0xFFFFFFFF; the result must be inverted at the end
static DWORD CrcUpdate(DWORD crc, const BYTE *p, size_t n)
{
	while (n--) crc = g_CrcTable[(crc ^ *p++) & 0xFF] ^ (crc >> 8);

	return crc;
}

// lower-case hex; out: at least 2 * n + 1 characters
static void ToHex(const BYTE *p, size_t n, wchar_t *out)
{
	static const wchar_t digits[] = L"0123456789abcdef";

	for (size_t i = 0; i < n; i++)
	{
		out[2 * i]     = digits[p[i] >> 4];
		out[2 * i + 1] = digits[p[i] & 0xF];
	}

	out[2 * n] = L'\0';
}

/******************************************************************************
*  Manifest (embedded resource, RT_MANIFEST)
******************************************************************************/

struct MANIFESTENUM
{
	bool found;
	WORD id;
};

static BOOL CALLBACK EnumManifestProc(HMODULE, LPCWSTR, LPWSTR lpName, LONG_PTR lParam)
{
	MANIFESTENUM *me = (MANIFESTENUM *) lParam;

	if (IS_INTRESOURCE(lpName))
	{
		me->found = true;
		me->id    = (WORD) (ULONG_PTR) lpName;

		return FALSE;
	}

	return TRUE;
}

static void AddManifestSection(REPORT *r, const wchar_t *szFilePath, bool bDll)
{
	wchar_t *xml   = NULL;
	WORD     id    = 0;
	DWORD    bytes = 0;

	// The file is mapped as data (nothing of it is executed)
	HMODULE hMod = LoadLibraryExW(szFilePath, NULL, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);

	if (hMod != NULL)
	{
		MANIFESTENUM me;

		me.found = false;
		me.id    = 0;

		EnumResourceNamesW(hMod, MAKEINTRESOURCEW(24), EnumManifestProc, (LONG_PTR) &me);

		if (me.found)
		{
			HRSRC hRes = FindResourceW(hMod, MAKEINTRESOURCEW(me.id), MAKEINTRESOURCEW(24));

			if (hRes != NULL)
			{
				const DWORD  sz    = SizeofResource(hMod, hRes);
				HGLOBAL      hGlob = LoadResource(hMod, hRes);
				const BYTE  *d     = hGlob != NULL ? (const BYTE *) LockResource(hGlob) : NULL;

				if (d != NULL && sz > 0 && sz <= 262144)
				{
					DWORD n = sz;

					if (n >= 3 && d[0] == 0xEF && d[1] == 0xBB && d[2] == 0xBF) // UTF-8 BOM
					{
						d += 3;
						n -= 3;
					}

					if (n >= 2 && d[0] == 0xFF && d[1] == 0xFE) // UTF-16 BOM
					{
						const size_t cch = (n - 2) / 2;

						xml = (wchar_t *) MAlloc((cch + 1) * sizeof(wchar_t));

						if (xml != NULL)
						{
							for (size_t i = 0; i < cch; i++) xml[i] = (wchar_t) Rd16(d + 2 + 2 * i);
						}
					}
					else
					{
						const int cch = MultiByteToWideChar(CP_UTF8, 0, (LPCSTR) d, (int) n, NULL, 0);

						if (cch > 0)
						{
							xml = (wchar_t *) MAlloc(((size_t) cch + 1) * sizeof(wchar_t));

							if (xml != NULL) MultiByteToWideChar(CP_UTF8, 0, (LPCSTR) d, (int) n, xml, cch);
						}
					}

					id    = me.id;
					bytes = sz;
				}
			}
		}

		FreeLibrary(hMod);
	}

	// a manifest next to the file ("program.exe.manifest")
	wchar_t *szExt = (wchar_t *) MAlloc((lstrlenW(szFilePath) + 16) * sizeof(wchar_t));
	bool     bExt  = false;

	if (szExt != NULL)
	{
		lstrcpyW(szExt, szFilePath);
		lstrcatW(szExt, L".manifest");

		// it has to be a file: a folder with that name is not a manifest
		const DWORD attr = GetFileAttributesW(szExt);

		bExt = attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
	}

	if (xml == NULL && !bExt)
	{
		if (!bDll)
		{
			RepSection(r, T(L"Manifest"), SECT_MANIFEST);
			RepText(r, T(L"No embedded manifest"));
		}
	}
	else
	{
		RepSection(r, T(L"Manifest"), SECT_MANIFEST);

		if (xml != NULL)
		{
			wchar_t sz[192];

			wsprintfW(sz, T(L"embedded, resource ID %d, %u bytes"), (int) id, (unsigned) bytes);
			RepPair(r, T(L"Source"), sz);

			AddManifestInfo(r, xml, bDll);
		}

		if (bExt)
		{
			RepPair(r, T(L"External file"), g_FSF.PointToName(szExt));
		}
	}

	MFree(szExt);
	MFree(xml);
}

/******************************************************************************
*  Digital signature (Authenticode)
******************************************************************************/

struct SIGNERINFO
{
	wchar_t subject[200];
	wchar_t issuer[200];
	wchar_t validity[64];
	wchar_t thumb[48];
	wchar_t digest[16];
	wchar_t timestamp[96];
	int     nested;
};

static void FormatUtcDate(const FILETIME *ft, wchar_t *out) // out: at least 16 characters
{
	SYSTEMTIME st;

	if (FileTimeToSystemTime(ft, &st))
	{
		wsprintfW(out, L"%02d/%02d/%d", st.wDay, st.wMonth, st.wYear);
	}
	else
	{
		lstrcpyW(out, L"?");
	}
}

// signing time of a counter signature (old style timestamps)
static bool GetLegacyTimestamp(PCMSG_SIGNER_INFO si, wchar_t *out)
{
	const DWORD enc = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;

	for (DWORD i = 0; i < si->UnauthAttrs.cAttr; i++)
	{
		const PCRYPT_ATTRIBUTE attr = &si->UnauthAttrs.rgAttr[i];

		if (attr->pszObjId == NULL || !StrEqA(attr->pszObjId, szOID_RSA_counterSign) || attr->cValue == 0) continue;

		DWORD cb = 0;

		if (!CryptDecodeObject(enc, PKCS7_SIGNER_INFO, attr->rgValue[0].pbData, attr->rgValue[0].cbData, 0, NULL, &cb) || cb == 0)
		{
			continue;
		}

		PCMSG_SIGNER_INFO cs = (PCMSG_SIGNER_INFO) MAlloc(cb);
		bool              ok = false;

		if (cs != NULL && CryptDecodeObject(enc, PKCS7_SIGNER_INFO, attr->rgValue[0].pbData, attr->rgValue[0].cbData, 0, cs, &cb))
		{
			for (DWORD k = 0; k < cs->AuthAttrs.cAttr && !ok; k++)
			{
				const PCRYPT_ATTRIBUTE a2 = &cs->AuthAttrs.rgAttr[k];

				if (a2->pszObjId == NULL || !StrEqA(a2->pszObjId, szOID_RSA_signingTime) || a2->cValue == 0) continue;

				FILETIME ft;
				DWORD    sz = sizeof(ft);

				if (CryptDecodeObject(enc, szOID_RSA_signingTime, a2->rgValue[0].pbData, a2->rgValue[0].cbData, 0, &ft, &sz))
				{
					SYSTEMTIME st;

					if (FileTimeToSystemTime(&ft, &st))
					{
						wsprintfW(out, L"%02d/%02d/%d  %02d:%02d:%02d UTC (counter signature)",
							st.wDay, st.wMonth, st.wYear, st.wHour, st.wMinute, st.wSecond);

						ok = true;
					}
				}
			}
		}

		MFree(cs);

		if (ok) return true;
	}

	return false;
}

// time stamp of an RFC 3161 time stamp token (modern signatures)
static bool GetRfc3161Timestamp(PCMSG_SIGNER_INFO si, wchar_t *out)
{
	for (DWORD i = 0; i < si->UnauthAttrs.cAttr; i++)
	{
		const PCRYPT_ATTRIBUTE attr = &si->UnauthAttrs.rgAttr[i];

		if (attr->pszObjId == NULL || !StrEqA(attr->pszObjId, szOID_RFC3161_counterSign) || attr->cValue == 0) continue;

		HCRYPTMSG hm = CryptMsgOpenToDecode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, 0, NULL, NULL);
		bool      ok = false;

		if (hm != NULL)
		{
			if (CryptMsgUpdate(hm, attr->rgValue[0].pbData, attr->rgValue[0].cbData, TRUE))
			{
				DWORD cb = 0;

				if (CryptMsgGetParam(hm, CMSG_CONTENT_PARAM, 0, NULL, &cb) && cb > 0)
				{
					BYTE *buf = (BYTE *) MAlloc(cb);

					if (buf != NULL && CryptMsgGetParam(hm, CMSG_CONTENT_PARAM, 0, buf, &cb))
					{
						wchar_t t[48];

						if (FindGenTime(buf, cb, t))
						{
							lstrcpyW(out, t);
							lstrcatW(out, L" (RFC 3161)");

							ok = true;
						}
					}

					MFree(buf);
				}
			}

			CryptMsgClose(hm);
		}

		if (ok) return true;
	}

	return false;
}

// Reads the (first) signer of the signature embedded in a file or of a catalog file
static bool GetSignerInfo(const wchar_t *szPath, SIGNERINFO *out)
{
	HCERTSTORE hStore = NULL;
	HCRYPTMSG  hMsg   = NULL;
	DWORD      enc    = 0;
	DWORD      ctype  = 0;
	DWORD      fmt    = 0;

	ZeroBytes(out, sizeof(*out));

	if (!CryptQueryObject(CERT_QUERY_OBJECT_FILE, szPath,
			CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED | CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED,
			CERT_QUERY_FORMAT_FLAG_BINARY, 0, &enc, &ctype, &fmt, &hStore, &hMsg, NULL))
	{
		return false;
	}

	bool              ok = false;
	DWORD             cb = 0;
	PCMSG_SIGNER_INFO si = NULL;

	if (CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, NULL, &cb) && cb > 0)
	{
		si = (PCMSG_SIGNER_INFO) MAlloc(cb);
	}

	if (si != NULL && CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, si, &cb))
	{
		ok = true;

		CopyStr(out->digest, ARRAYSIZE(out->digest), DigestAlgName(si->HashAlgorithm.pszObjId));

		CERT_INFO ci;

		ZeroBytes(&ci, sizeof(ci));

		ci.Issuer       = si->Issuer;
		ci.SerialNumber = si->SerialNumber;

		PCCERT_CONTEXT pCert = CertFindCertificateInStore(hStore, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SUBJECT_CERT, &ci, NULL);

		if (pCert != NULL)
		{
			CertGetNameStringW(pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, out->subject, ARRAYSIZE(out->subject));
			CertGetNameStringW(pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_ISSUER_FLAG, NULL, out->issuer, ARRAYSIZE(out->issuer));

			wchar_t d1[16];
			wchar_t d2[16];

			FormatUtcDate(&pCert->pCertInfo->NotBefore, d1);
			FormatUtcDate(&pCert->pCertInfo->NotAfter, d2);

			wsprintfW(out->validity, L"%s - %s", d1, d2);

			BYTE  hash[20];
			DWORD hl = sizeof(hash);

			if (CertGetCertificateContextProperty(pCert, CERT_SHA1_HASH_PROP_ID, hash, &hl) && hl <= sizeof(hash))
			{
				ToHex(hash, hl, out->thumb);
			}

			CertFreeCertificateContext(pCert);
		}

		if (!GetRfc3161Timestamp(si, out->timestamp))
		{
			GetLegacyTimestamp(si, out->timestamp);
		}

		// additional (nested) signatures, for example SHA-1 plus SHA-256
		for (DWORD i = 0; i < si->UnauthAttrs.cAttr; i++)
		{
			const PCRYPT_ATTRIBUTE attr = &si->UnauthAttrs.rgAttr[i];

			if (attr->pszObjId != NULL && StrEqA(attr->pszObjId, "1.3.6.1.4.1.311.2.4.1"))
			{
				out->nested += (int) attr->cValue;
			}
		}
	}

	MFree(si);

	if (hStore != NULL) CertCloseStore(hStore, 0);
	if (hMsg != NULL)   CryptMsgClose(hMsg);

	return ok;
}

static LONG VerifyTrust(WINTRUST_DATA *wd)
{
	GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;

	return WinVerifyTrust((HWND) INVALID_HANDLE_VALUE, &action, wd);
}

// signature embedded in the file
static LONG VerifyEmbeddedTrust(const wchar_t *szPath)
{
	WINTRUST_FILE_INFO fi;
	WINTRUST_DATA      wd;

	ZeroBytes(&fi, sizeof(fi));
	ZeroBytes(&wd, sizeof(wd));

	fi.cbStruct       = sizeof(fi);
	fi.pcwszFilePath  = szPath;

	wd.cbStruct             = sizeof(wd);
	wd.dwUIChoice           = WTD_UI_NONE;
	wd.fdwRevocationChecks  = g_Cfg.revocation ? WTD_REVOKE_WHOLECHAIN : WTD_REVOKE_NONE;
	wd.dwUnionChoice        = WTD_CHOICE_FILE;
	wd.pFile                = &fi;
	wd.dwStateAction        = 0; // WTD_STATEACTION_IGNORE
	wd.dwProvFlags          = g_Cfg.revocation ? WTD_REVOCATION_CHECK_CHAIN : (WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL);

	return VerifyTrust(&wd);
}

// Same layout as WINTRUST_CATALOG_INFO of the Windows 8 SDK (hCatAdmin at the end)
struct WINTRUST_CATALOG_INFO2
{
	DWORD          cbStruct;
	DWORD          dwCatalogVersion;
	LPCWSTR        pcwszCatalogFilePath;
	LPCWSTR        pcwszMemberTag;
	LPCWSTR        pcwszMemberFilePath;
	HANDLE         hMemberFile;
	BYTE          *pbCalculatedFileHash;
	DWORD          cbCalculatedFileHash;
	PCCTL_CONTEXT  pcCatalogContext;
	HCATADMIN      hCatAdmin;
};

typedef BOOL (WINAPI *PFN_CATADMIN_ACQUIRE2)(HCATADMIN *, const GUID *, PCWSTR, const CERT_STRONG_SIGN_PARA *, DWORD);
typedef BOOL (WINAPI *PFN_CATADMIN_CALCHASH2)(HCATADMIN, HANDLE, DWORD *, BYTE *, DWORD);

// The verification of the file as a member of one catalog.
static LONG VerifyCatalogMember(HCATADMIN hAdmin, HANDLE hFile, const wchar_t *szPath, BYTE *hash, DWORD cbHash, const wchar_t *szCatalogFile)
{
	wchar_t tag[140];

	ToHex(hash, cbHash, tag);

	for (wchar_t *t = tag; *t; t++)
	{
		if (*t >= L'a' && *t <= L'z') *t = (wchar_t) (*t - 32);
	}

	WINTRUST_CATALOG_INFO2 wc;
	WINTRUST_DATA          wd;

	ZeroBytes(&wc, sizeof(wc));
	ZeroBytes(&wd, sizeof(wd));

	wc.cbStruct              = sizeof(wc);
	wc.pcwszCatalogFilePath  = szCatalogFile;
	wc.pcwszMemberTag        = tag;
	wc.pcwszMemberFilePath   = szPath;
	wc.hMemberFile           = hFile;
	wc.pbCalculatedFileHash  = hash;
	wc.cbCalculatedFileHash  = cbHash;
	wc.hCatAdmin             = hAdmin;

	wd.cbStruct             = sizeof(wd);
	wd.dwUIChoice           = WTD_UI_NONE;
	wd.fdwRevocationChecks  = g_Cfg.revocation ? WTD_REVOKE_WHOLECHAIN : WTD_REVOKE_NONE;
	wd.dwUnionChoice        = WTD_CHOICE_CATALOG;
	wd.pCatalog             = (WINTRUST_CATALOG_INFO *) &wc;
	wd.dwStateAction        = 0; // WTD_STATEACTION_IGNORE
	wd.dwProvFlags          = g_Cfg.revocation ? WTD_REVOCATION_CHECK_CHAIN : (WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL);

	return VerifyTrust(&wd);
}

// How many catalogs that list the same file are tried at most.
#define MAX_CATALOGS_TRIED 32

// Looks for the file in the catalogs of Windows (most system files are signed that way,
// with no signature inside of them). A file can be listed by several catalogs (an old
// one and a new one, one for each update...): they are all tried, and the first one that
// verifies is the answer. If none verifies, the answer is the result of the first
// catalog that lists the file.
// Returns true if the file is in at least one catalog; then *pTrust is the result of the
// verification and szCatalog the catalog file.
//
// About the handles of the catalogs: the documentation says that, to go on with the
// enumeration, the previous handle is passed to CryptCATAdminEnumCatalogFromHash, but not
// whether that function releases it. A handle that has been passed is therefore never
// released here (releasing it twice would be a crash, while not releasing it only costs a
// small block of memory, and only for a file that is listed by several catalogs). The
// handle that is not passed (the one of the catalog that is the answer) is released.
static bool FindInCatalog(const wchar_t *szPath, wchar_t *szCatalog, size_t cch, LONG *pTrust)
{
	HANDLE hFile = CreateFileW(szPath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

	if (hFile == INVALID_HANDLE_VALUE) return false;

	HMODULE                hWt     = GetModuleHandleW(L"wintrust.dll");
	PFN_CATADMIN_ACQUIRE2  pAcq2   = hWt ? (PFN_CATADMIN_ACQUIRE2)  (void *) GetProcAddress(hWt, "CryptCATAdminAcquireContext2") : NULL;
	PFN_CATADMIN_CALCHASH2 pCalc2  = hWt ? (PFN_CATADMIN_CALCHASH2) (void *) GetProcAddress(hWt, "CryptCATAdminCalcHashFromFileHandle2") : NULL;
	bool                   found   = false;
	bool                   valid   = false;

	// 1st pass: catalogs with SHA-256 hashes (Windows 8 and later), 2nd: SHA-1
	for (int pass = 0; pass < 2 && !valid; pass++)
	{
		const bool sha256 = pass == 0;
		HCATADMIN  hAdmin = NULL;

		if (sha256)
		{
			if (pAcq2 == NULL || pCalc2 == NULL || !pAcq2(&hAdmin, NULL, L"SHA256", NULL, 0)) continue;
		}
		else if (!CryptCATAdminAcquireContext(&hAdmin, NULL, 0))
		{
			continue;
		}

		BYTE  hash[64];
		DWORD cbHash = sizeof(hash);
		BOOL  okHash = sha256 ? pCalc2(hAdmin, hFile, &cbHash, hash, 0)
		                      : CryptCATAdminCalcHashFromFileHandle(hFile, &cbHash, hash, 0);

		if (okHash && cbHash > 0 && cbHash <= sizeof(hash))
		{
			HCATINFO hPrev = NULL; // the catalog that came before, to go on with the enumeration

			for (int n = 0; n < MAX_CATALOGS_TRIED; n++)
			{
				HCATINFO hCat = CryptCATAdminEnumCatalogFromHash(hAdmin, hash, cbHash, 0, n ? &hPrev : NULL);

				if (hCat == NULL) break;

				CATALOG_INFO ci;

				ZeroBytes(&ci, sizeof(ci));

				ci.cbStruct = sizeof(ci);

				if (CryptCATCatalogInfoFromContext(hCat, &ci, 0))
				{
					const LONG crc = VerifyCatalogMember(hAdmin, hFile, szPath, hash, cbHash, ci.wszCatalogFile);

					if (!found || (crc == 0 && !valid))
					{
						*pTrust = crc;

						size_t k = 0;

						while (k + 1 < cch && ci.wszCatalogFile[k]) { szCatalog[k] = ci.wszCatalogFile[k]; k++; }

						szCatalog[k] = L'\0';

						found = true;
					}

					if (crc == 0) valid = true;
				}

				if (valid || n == MAX_CATALOGS_TRIED - 1)
				{
					// the answer, or the last one that is tried: it is not passed on, so it is released here
					CryptCATAdminReleaseCatalogContext(hAdmin, hCat, 0);

					break;
				}

				hPrev = hCat; // from here the enumeration has it
			}
		}

		CryptCATAdminReleaseContext(hAdmin, 0);
	}

	CloseHandle(hFile);

	return found;
}

static void TrustStatusText(LONG rc, wchar_t *out) // out: at least 160 characters
{
	switch (rc)
	{
	case 0:
		lstrcpyW(out, g_Cfg.revocation ? T(L"valid") : T(L"valid (revocation was not checked)"));
		return;
	case TRUST_E_BAD_DIGEST:
		lstrcpyW(out, T(L"INVALID: the file was modified after it was signed"));
		return;
	case CERT_E_UNTRUSTEDROOT:
		lstrcpyW(out, T(L"the certificate chain ends in a root that is not trusted"));
		return;
	case CERT_E_CHAINING:
		lstrcpyW(out, T(L"the certificate chain cannot be built"));
		return;
	case CERT_E_EXPIRED:
		lstrcpyW(out, T(L"the certificate has expired"));
		return;
	case CERT_E_REVOKED:
		lstrcpyW(out, T(L"the certificate was revoked"));
		return;
	case TRUST_E_EXPLICIT_DISTRUST:
		lstrcpyW(out, T(L"the signer is explicitly not trusted"));
		return;
	case TRUST_E_SUBJECT_NOT_TRUSTED:
		lstrcpyW(out, T(L"the signer is not trusted"));
		return;
	case CRYPT_E_SECURITY_SETTINGS:
		lstrcpyW(out, T(L"blocked by the security settings"));
		return;
	case TRUST_E_PROVIDER_UNKNOWN:
		wsprintfW(out, T(L"could not be verified: trust provider not available (error 0x%08X)"), (unsigned int) rc);
		return;
	case TRUST_E_SUBJECT_FORM_UNKNOWN:
		wsprintfW(out, T(L"could not be verified: file format not supported by the trust provider (error 0x%08X)"), (unsigned int) rc);
		return;
	}

	wsprintfW(out, T(L"could not be verified (error 0x%08X)"), (unsigned int) rc);
}

static void AddSignerLines(REPORT *r, const SIGNERINFO *si)
{
	if (si->subject[0])   RepPair(r, T(L"Signer"),     si->subject);
	if (si->issuer[0])    RepPair(r, T(L"Issuer"),     si->issuer);
	if (si->validity[0])  RepPair(r, T(L"Valid"),      si->validity);
	if (si->thumb[0])     RepPair(r, T(L"Thumbprint"), si->thumb);
	if (si->digest[0])    RepPair(r, T(L"Digest"),     si->digest);
	if (si->timestamp[0]) RepPair(r, T(L"Timestamp"),  si->timestamp);

	if (si->nested > 0)
	{
		wchar_t sz[160];

		wsprintfW(sz, T(L"%d more signature(s) nested"), si->nested);
		RepPair(r, T(L"Additional"), sz);
	}
}

struct SIGSUMMARY
{
	bool       checked;    // false: nothing to report (not signed and not an executable)
	int        kind;       // 0: not signed, 1: signature inside of the file, 2: catalog,
	                       // 3: not known (the check could not be done)
	LONG       rc;         // result of the verification (kind 3: why it could not be done)
	LONG       embRc;      // result for the signature inside of the file
	bool       embTable;   // Windows found no signature in the file, but the file has a certificate table
	wchar_t    catalog[MAX_PATH];
	bool       haveSigner;
	SIGNERINFO si;
};

// bCertTable: the PE header declares a certificate table
static void GetSignatureSummary(const wchar_t *szFilePath, bool bPE, bool bCertTable, SIGSUMMARY *s)
{
	ZeroBytes(s, sizeof(*s));

	// What the result says about the signature inside of the file. TRUST_E_NOSIGNATURE
	// (noSig) means that Windows found no signature, but Windows returns the same code for
	// a signature that cannot be read or is not valid, so the PE header is consulted too:
	// a file that declares a certificate table is not "not signed". The errors of the
	// trust provider (cannot) mean that the check could not be done, because the provider
	// is not available or does not know the action or the format of the file: this says
	// nothing about the file and it is NOT the same as "not signed". Any other result
	// means that there is a signature, and rc is the result of its verification.
	const LONG rc       = VerifyEmbeddedTrust(szFilePath);
	const bool noSig    = rc == TRUST_E_NOSIGNATURE;
	const bool cannot   = rc == TRUST_E_SUBJECT_FORM_UNKNOWN || rc == TRUST_E_PROVIDER_UNKNOWN || rc == TRUST_E_ACTION_UNKNOWN;
	const bool badTable = noSig && bPE && bCertTable;

	if ((noSig || cannot) && !bPE) return; // a file that cannot be signed, or just not signed: nothing to say

	s->checked  = true;
	s->embRc    = rc;
	s->embTable = badTable;

	if (!noSig && !cannot)
	{
		s->kind       = 1;
		s->rc         = rc;
		s->haveSigner = GetSignerInfo(szFilePath, &s->si);

		return;
	}

	// no usable signature inside of the file: look into the catalogs of Windows
	LONG crc = 0;

	if (FindInCatalog(szFilePath, s->catalog, ARRAYSIZE(s->catalog), &crc))
	{
		s->kind       = 2;
		s->rc         = crc;
		s->haveSigner = GetSignerInfo(s->catalog, &s->si);
	}
	else if (badTable)
	{
		// the file has a certificate table and no catalog lists it: what it says about the
		// file is that its signature is there but cannot be used, not that there is none
		s->kind = 1;
		s->rc   = rc;
	}
	else if (cannot)
	{
		// neither a signature nor a catalog was found, but the check of the file could not
		// be done: it is not possible to say that the file is not signed
		s->kind = 3;
		s->rc   = rc;
	}
	// else: kind 0, the file is not signed
}

// The text for the signature inside of the file. TRUST_E_NOSIGNATURE is only shown for a
// file that has a certificate table (see GetSignatureSummary): there is a signature, and
// Windows cannot use it.
static void EmbeddedStatusText(LONG rc, bool bTable, wchar_t *out) // out: at least 160 characters
{
	if (rc == TRUST_E_NOSIGNATURE && bTable)
	{
		wsprintfW(out, T(L"present, but it cannot be read or is not valid (error 0x%08X)"), (unsigned int) rc);
		return;
	}

	TrustStatusText(rc, out);
}

static void AddSignatureSection(REPORT *r, const wchar_t *szFilePath, bool bPE, bool bCertTable)
{
	SIGSUMMARY ss;

	GetSignatureSummary(szFilePath, bPE, bCertTable, &ss);

	if (!ss.checked) return;

	RepSection(r, T(L"Digital signature"), SECT_SIGN);

	wchar_t sz[192];

	if (ss.kind == 1)
	{
		EmbeddedStatusText(ss.rc, ss.embTable, sz);
		RepPair(r, T(L"Embedded signature"), sz);

		if (ss.haveSigner) AddSignerLines(r, &ss.si);
	}
	else if (ss.kind == 2)
	{
		if (ss.embRc == TRUST_E_NOSIGNATURE && !ss.embTable)
		{
			RepPair(r, T(L"Embedded signature"), T(L"none"));
		}
		else
		{
			EmbeddedStatusText(ss.embRc, ss.embTable, sz); // unusable, or the check of the file itself could not be done
			RepPair(r, T(L"Embedded signature"), sz);
		}

		TrustStatusText(ss.rc, sz);

		STRBUF sb;

		ZeroBytes(&sb, sizeof(sb));

		SbAppendStr(&sb, g_FSF.PointToName(ss.catalog));
		SbAppendStr(&sb, L": ");
		SbAppendStr(&sb, sz);

		RepPair(r, T(L"Catalog signature"), sb.p);

		MFree(sb.p);

		if (ss.haveSigner) AddSignerLines(r, &ss.si);
	}
	else if (ss.kind == 3)
	{
		TrustStatusText(ss.rc, sz);
		RepPair(r, T(L"Signature"), sz);
	}
	else
	{
		RepPair(r, T(L"Signature"), T(L"none"));
	}
}

/******************************************************************************
*  Hashes, calculated only when the user asks for them
******************************************************************************/

// done * 100 / total, with 32 bit numbers (a 64 bit division is a call to the compiler
// library on 32 bit CPUs)
static int Percent(unsigned long long done, unsigned long long total)
{
	if (!total || done >= total) return 100;

	unsigned shift = 0;

	while ((total >> shift) > 0xFFFFFF) shift++; // total fits in 24 bits, done * 100 in 32

	const DWORD t = (DWORD) (total >> shift);
	const DWORD d = (DWORD) (done >> shift);

	return t ? (int) (d * 100 / t) : 100;
}

static void ShowProgress(int pct)
{
	wchar_t        sz[160];
	const wchar_t *Msg[2];

	wsprintfW(sz, T(L"Calculating hashes: %d%%  (Esc to cancel)"), pct);

	Msg[0] = PLUGIN_TITLE;
	Msg[1] = sz;

	// no buttons: Far shows the message and goes on
	g_Info.Message(&PLUGIN_GUID, NULL, FMSG_LEFTALIGN, NULL, Msg, ARRAYSIZE(Msg), 0);
}

// The result is 0 when the hashes were calculated, 1 when the user cancelled, 2 when it
// could not be done (the file cannot be read, or there is no memory).
// MD5, SHA-1 and SHA-256 do not depend on each other, nor on the CRC-32: an algorithm that
// is not available (MD5 can be refused by the policy of the system, for example in FIPS
// mode) or that fails is shown as "not available", and the other values are shown.
static int ComputeHashes(REPORT *r, const wchar_t *szFilePath, ULONGLONG size)
{
	static const wchar_t *const Alg[3]  = { L"MD5", L"SHA1", L"SHA256" };
	static const wchar_t *const Name[3] = { L"MD5", L"SHA-1", L"SHA-256" };
	static const DWORD          Len[3]  = { 16, 20, 32 };

	HANDLE h = CreateFileW(szFilePath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);

	if (h == INVALID_HANDLE_VALUE) return 2;

	BCRYPT_ALG_HANDLE  ha[3];
	BCRYPT_HASH_HANDLE hh[3];
	BYTE              *obj[3];
	bool               algOk[3];      // the algorithm is available and it still works
	bool               readOk = true; // the file is read to its end
	const DWORD        CHUNK = 1 << 20;
	BYTE              *buf   = (BYTE *) MAlloc(CHUNK);

	ZeroBytes(ha, sizeof(ha));
	ZeroBytes(hh, sizeof(hh));
	ZeroBytes(obj, sizeof(obj));

	CrcInit();

	if (buf == NULL) readOk = false;

	for (int i = 0; i < 3; i++)
	{
		DWORD objLen = 0;
		DWORD res    = 0;

		algOk[i] = readOk &&
			BCryptOpenAlgorithmProvider(&ha[i], Alg[i], NULL, 0) >= 0 &&
			BCryptGetProperty(ha[i], BCRYPT_OBJECT_LENGTH, (PUCHAR) &objLen, sizeof(objLen), &res, 0) >= 0 &&
			(obj[i] = (BYTE *) MAlloc(objLen)) != NULL &&
			BCryptCreateHash(ha[i], &hh[i], obj[i], objLen, NULL, 0, 0) >= 0;
	}

	DWORD     crc       = 0xFFFFFFFF;
	ULONGLONG done      = 0;
	int       lastPct   = -1;
	bool      cancelled = false;
	const bool bProgress = size >= (4ULL << 20);

	if (readOk && bProgress) ShowProgress(0);

	while (readOk)
	{
		DWORD got = 0;

		if (!ReadFile(h, buf, CHUNK, &got, NULL))
		{
			readOk = false;
			break;
		}

		if (got == 0) break;

		crc = CrcUpdate(crc, buf, got);

		for (int i = 0; i < 3; i++)
		{
			if (algOk[i] && BCryptHashData(hh[i], buf, got, 0) < 0) algOk[i] = false;
		}

		done += got;

		if (bProgress)
		{
			const int pct = Percent(done, size);

			if (pct != lastPct)
			{
				lastPct = pct;
				ShowProgress(pct > 100 ? 100 : pct);
			}
		}

		if (GetAsyncKeyState(VK_ESCAPE) & 0x8000)
		{
			cancelled = true;
			break;
		}
	}

	BYTE digest[3][32];

	ZeroBytes(digest, sizeof(digest));

	for (int i = 0; i < 3 && readOk && !cancelled; i++)
	{
		if (algOk[i] && BCryptFinishHash(hh[i], digest[i], Len[i], 0) < 0) algOk[i] = false;
	}

	for (int i = 0; i < 3; i++)
	{
		if (hh[i]) BCryptDestroyHash(hh[i]);
		if (ha[i]) BCryptCloseAlgorithmProvider(ha[i], 0);

		MFree(obj[i]);
	}

	MFree(buf);
	CloseHandle(h);

	if (cancelled) return 1;
	if (!readOk)   return 2;

	RepSection(r, T(L"Hashes"), 0);

	wchar_t hex[80];

	for (int i = 0; i < 3; i++)
	{
		if (algOk[i])
		{
			ToHex(digest[i], Len[i], hex);
			RepPair(r, Name[i], hex);
		}
		else
		{
			RepPair(r, Name[i], T(L"not available"));
		}
	}

	wsprintfW(hex, L"%08x", (unsigned int) ~crc);
	RepPair(r, L"CRC-32", hex);

	return 0;
}

/******************************************************************************
*  Summary table of several files: rows and export formats (no Windows API
*  besides the formatting helpers)
******************************************************************************/

struct ROW
{
	wchar_t  *path;     // full path, owned
	size_t    nameOfs;  // offset of the file name inside of path
	DWORD     attr;     // file attributes
	ULONGLONG size;
	FILETIME  mtime;
	DWORD     stamp;    // time stamp of the PE header
	bool      hasStamp;
	bool      repro;    // deterministic build: the time stamp is not a date
	wchar_t   fileVer[80];
	wchar_t   prodVer[80];
	wchar_t   desc[128];
	wchar_t   company[96];
	wchar_t   product[96];
	wchar_t   origName[96];
	wchar_t   machine[12];
	wchar_t   type[8];
	wchar_t   managed[12];
	wchar_t   sig[24];
	wchar_t   signer[100];
};

enum
{
	C_NAME, C_DIR, C_SIZE, C_MODIFIED, C_FILEVER, C_PRODVER, C_DESC, C_COMPANY, C_PRODUCT,
	C_ORIG, C_MACHINE, C_TYPE, C_NET, C_COMPILED, C_SIG, C_SIGNER,
	C_COUNT
};

static const wchar_t *const ColTitle[C_COUNT] =
{
	L"Name", L"Folder", L"Size", L"Modified", L"File version", L"Product version", L"Description",
	L"Company", L"Product", L"Original name", L"Machine", L"Type", L".NET", L"Compiled (UTC)",
	L"Signature", L"Signer"
};

// columns of the text export (the table on the screen has its own sets, see ShowTable)
static const int TextCols[]    = { C_NAME, C_FILEVER, C_MACHINE, C_TYPE, C_NET, C_SIG, C_SIZE, C_MODIFIED, C_DESC, C_COMPANY };

static size_t ColumnCap(int col)
{
	switch (col)
	{
	case C_NAME:    return 48;
	case C_FILEVER: return 24;
	case C_DESC:    return 48;
	case C_COMPANY: return 32;
	}

	return 40;
}

static void SbReset(STRBUF *sb)
{
	sb->len = 0;

	if (sb->p) sb->p[0] = L'\0';
}

// 2026-11-20 14:30:05 (UTC) from a PE time stamp
static void FormatStampIso(DWORD ts, wchar_t *out) // out: at least 24 characters
{
	const unsigned long long t = 116444736000000000ULL + (unsigned long long) ts * 10000000ULL;
	FILETIME   ft;
	SYSTEMTIME st;

	ft.dwLowDateTime  = (DWORD) t;
	ft.dwHighDateTime = (DWORD) (t >> 32);

	if (FileTimeToSystemTime(&ft, &st))
	{
		wsprintfW(out, L"%04d-%02d-%02d %02d:%02d:%02d", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
	}
	else
	{
		out[0] = L'\0';
	}
}

static void FormatRowTime(const FILETIME *ft, bool csv, wchar_t *out) // out: at least 32 characters
{
	FILETIME   lft;
	SYSTEMTIME st;

	if ((ft->dwLowDateTime | ft->dwHighDateTime) && FileTimeToLocalFileTime(ft, &lft) && FileTimeToSystemTime(&lft, &st))
	{
		if (csv) wsprintfW(out, L"%04d-%02d-%02d %02d:%02d:%02d", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
		else     wsprintfW(out, L"%02d/%02d/%d  %02d:%02d", st.wDay, st.wMonth, st.wYear, st.wHour, st.wMinute);
	}
	else
	{
		out[0] = L'\0';
	}
}

// the text of one cell; csv: for the exports (machine readable), otherwise for the screen
static void GetFieldText(const ROW *r, int col, bool csv, STRBUF *t)
{
	wchar_t sz[64];

	SbReset(t);

	switch (col)
	{
	case C_NAME:
		SbAppendStr(t, r->path + r->nameOfs);
		break;

	case C_DIR:
		{
			size_t n = r->nameOfs;

			// The trailing backslash is dropped, but not from a root: "C:\" and "\\?\C:\"
			// stay as they are ("C:" would be the current folder of the drive, which is
			// another folder), and so does "\".
			if (n > 1 && r->path[n - 1] == L'\\' && r->path[n - 2] != L':') n--;

			SbAppend(t, r->path, n);
		}
		break;

	case C_SIZE:
		if (csv) U64ToStr(r->size, sz);
		else     FormatGrouped(r->size, sz);

		SbAppendStr(t, sz);
		break;

	case C_MODIFIED:
		FormatRowTime(&r->mtime, csv, sz);
		SbAppendStr(t, sz);
		break;

	case C_FILEVER: SbAppendStr(t, r->fileVer); break;
	case C_PRODVER: SbAppendStr(t, r->prodVer); break;
	case C_DESC:    SbAppendStr(t, r->desc);    break;
	case C_COMPANY: SbAppendStr(t, r->company); break;
	case C_PRODUCT: SbAppendStr(t, r->product); break;
	case C_ORIG:    SbAppendStr(t, r->origName); break;
	case C_MACHINE: SbAppendStr(t, r->machine); break;
	case C_TYPE:    SbAppendStr(t, r->type);    break;
	case C_NET:     SbAppendStr(t, r->managed); break;

	case C_COMPILED:
		if (r->hasStamp)
		{
			FormatStampIso(r->stamp, sz);
			SbAppendStr(t, sz);

			if (r->repro) SbAppendStr(t, csv ? T(L" (deterministic build)") : L"*");
		}
		break;

	case C_SIG:     SbAppendStr(t, r->sig);    break;
	case C_SIGNER:  SbAppendStr(t, r->signer); break;
	}

	// on the screen an empty cell is shown as a dash (but not the .NET column)
	if (!csv && t->len == 0 && col != C_NET && col != C_DIR)
	{
		SbAppend(t, L"-", 1);
	}
}

// Columns of fixed width: header at index 0, then one line for each row.
// maxWidth == 0: no limit
static void BuildTable(const ROW *rows, size_t n, const int *cols, int nc, size_t maxWidth, LINES *L)
{
	size_t w[C_COUNT];
	STRBUF t;

	ZeroBytes(&t, sizeof(t));

	for (int c = 0; c < nc; c++)
	{
		const size_t cap = ColumnCap(cols[c]);

		w[c] = (size_t) lstrlenW(T(ColTitle[cols[c]]));

		for (size_t i = 0; i < n; i++)
		{
			GetFieldText(&rows[i], cols[c], false, &t);

			if (t.len > w[c]) w[c] = t.len;
		}

		if (w[c] > cap) w[c] = cap;
	}

	size_t total = 0;

	for (int c = 0; c < nc; c++) total += w[c] + (c ? 2 : 0);

	if (maxWidth && total > maxWidth)
	{
		// the first column (the name) gives way
		const size_t over = total - maxWidth;
		const size_t newW = w[0] > over + 12 ? w[0] - over : 12;

		total = total - w[0] + newW;
		w[0]  = newW;
	}

	for (size_t i = 0; i <= n; i++)
	{
		wchar_t *s = (wchar_t *) MAlloc((total + 1) * sizeof(wchar_t));
		size_t   o = 0;

		if (s == NULL) break;

		for (int c = 0; c < nc; c++)
		{
			const wchar_t *text;
			size_t         len;

			if (i == 0)
			{
				text = T(ColTitle[cols[c]]);
				len  = (size_t) lstrlenW(text);
			}
			else
			{
				GetFieldText(&rows[i - 1], cols[c], false, &t);

				text = t.p ? t.p : L"";
				len  = t.len;
			}

			if (c) { s[o++] = L' '; s[o++] = L' '; }

			size_t shown = len > w[c] ? w[c] : len;
			bool   cut   = len > w[c];

			if (cut && shown > 0) shown--;

			const bool right = cols[c] == C_SIZE;

			if (right) for (size_t k = shown + (cut ? 1 : 0); k < w[c]; k++) s[o++] = L' ';

			for (size_t k = 0; k < shown; k++) s[o++] = Sanitize(text[k]);

			if (cut) s[o++] = L'~';

			if (!right) for (size_t k = shown + (cut ? 1 : 0); k < w[c]; k++) s[o++] = L' ';
		}

		s[o] = L'\0';

		LinesPush(L, s, o, false);
	}

	MFree(t.p);
}

// One field of a delimited export.
// csv: quotes when needed, and protection against formulas: a cell starting with
// = + - @ (or with a tab or a carriage return) can be calculated by a spreadsheet, so it
// gets a leading apostrophe. A minus sign counts even before a digit: none of the fields
// is a negative number, and "-2+3" or "-1+cmd|..." would be a formula too.
// otherwise (tab separated, for the clipboard): no quotes, line breaks become blanks.
static void AppendDelimitedField(STRBUF *out, const wchar_t *s, size_t n, wchar_t sep, bool csv)
{
	if (!csv)
	{
		for (size_t i = 0; i < n; i++)
		{
			wchar_t c = s[i];

			if (c == L'\t' || c == L'\r' || c == L'\n') c = L' ';

			SbAppend(out, &c, 1);
		}

		return;
	}

	const bool formula = n > 0 && (s[0] == L'=' || s[0] == L'+' || s[0] == L'-' || s[0] == L'@' ||
		s[0] == L'\t' || s[0] == L'\r');

	bool quote = formula;

	for (size_t i = 0; i < n; i++)
	{
		if (s[i] == sep || s[i] == L'"' || s[i] == L'\r' || s[i] == L'\n') { quote = true; break; }
	}

	if (quote)   SbAppend(out, L"\"", 1);
	if (formula) SbAppend(out, L"'", 1);

	for (size_t i = 0; i < n; i++)
	{
		if (s[i] == L'"') SbAppend(out, L"\"", 1);

		SbAppend(out, &s[i], 1);
	}

	if (quote) SbAppend(out, L"\"", 1);
}

// All the columns, header first. Rows end with CR LF.
static void BuildDelimited(const ROW *rows, size_t n, wchar_t sep, bool csv, STRBUF *out)
{
	STRBUF t;

	ZeroBytes(&t, sizeof(t));

	for (size_t i = 0; i <= n; i++)
	{
		for (int c = 0; c < C_COUNT; c++)
		{
			if (c) SbAppend(out, &sep, 1);

			if (i == 0)
			{
				AppendDelimitedField(out, T(ColTitle[c]), (size_t) lstrlenW(T(ColTitle[c])), sep, csv);
			}
			else
			{
				GetFieldText(&rows[i - 1], c, true, &t);

				AppendDelimitedField(out, t.p ? t.p : L"", t.len, sep, csv);
			}
		}

		SbAppend(out, L"\r\n", 2);
	}

	MFree(t.p);
}

// The fixed width table, as text (for the .txt export)
static void BuildTextTable(const ROW *rows, size_t n, STRBUF *out)
{
	LINES L;

	ZeroBytes(&L, sizeof(L));

	BuildTable(rows, n, TextCols, (int) ARRAYSIZE(TextCols), 0, &L);

	for (size_t i = 0; i < L.n; i++)
	{
		// no trailing blanks
		size_t len = (size_t) lstrlenW(L.a[i].text);

		while (len && L.a[i].text[len - 1] == L' ') len--;

		SbAppend(out, L.a[i].text, len);
		SbAppend(out, L"\r\n", 2);
	}

	LinesFree(&L);
}

// --- list of file names ---------------------------------------------------------

struct NAMELIST
{
	wchar_t **a;
	size_t    n;
	size_t    cap;
};

static bool NlAdd(NAMELIST *nl, const wchar_t *path)
{
	if (nl->n == nl->cap)
	{
		const size_t ncap = nl->cap ? nl->cap * 2 : 64;
		wchar_t    **na   = (wchar_t **) MRealloc(nl->a, ncap * sizeof(wchar_t *));

		if (na == NULL) return false;

		nl->a   = na;
		nl->cap = ncap;
	}

	wchar_t *copy = (wchar_t *) MAlloc(((size_t) lstrlenW(path) + 1) * sizeof(wchar_t));

	if (copy == NULL) return false;

	lstrcpyW(copy, path);

	nl->a[nl->n++] = copy;

	return true;
}

static void NlFree(NAMELIST *nl)
{
	for (size_t i = 0; i < nl->n; i++) MFree(nl->a[i]);

	MFree(nl->a);
	ZeroBytes(nl, sizeof(*nl));
}

/******************************************************************************
*  The file itself
******************************************************************************/

static void AddFileSection(REPORT *r, const wchar_t *szFilePath, const WIN32_FILE_ATTRIBUTE_DATA *pFad)
{
	wchar_t sz[200];

	RepSection(r, T(L"File"), SECT_FILE);

	RepPair(r, T(L"Path"), szFilePath);

	if (!(pFad->dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
	{
		FormatSize(((unsigned long long) pFad->nFileSizeHigh << 32) | pFad->nFileSizeLow, sz);
		RepPair(r, T(L"Size"), sz);
	}

	FormatFileTimeStr(&pFad->ftCreationTime, sz);
	RepPair(r, T(L"Created"), sz);

	FormatFileTimeStr(&pFad->ftLastWriteTime, sz);
	RepPair(r, T(L"Modified"), sz);

	FormatFileTimeStr(&pFad->ftLastAccessTime, sz);
	RepPair(r, T(L"Accessed"), sz);

	FormatAttributes(pFad->dwFileAttributes, sz, ARRAYSIZE(sz));
	RepPair(r, T(L"Attributes"), sz);
}

static void ProcessFile(const wchar_t *szFilePath, const wchar_t *szFileName)
{
	WIN32_FILE_ATTRIBUTE_DATA fad;

	if (!GetFileAttributesExW(szFilePath, GetFileExInfoStandard, &fad))
	{
		MsgBox(T(L"Cannot access the file"), szFileName, TRUE);
		return;
	}

	REPORT  rep;
	VERINFO vi;
	PEINFO  pei;

	MemFailReset();

	ZeroBytes(&rep, sizeof(rep));
	ZeroBytes(&vi, sizeof(vi));
	ZeroBytes(&pei, sizeof(pei));

	AddFileSection(&rep, szFilePath, &fad);

	const bool      bDir  = (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
	const ULONGLONG qSize = ((ULONGLONG) fad.nFileSizeHigh << 32) | fad.nFileSizeLow;

	// What is not shown is not read, when it can be avoided. The PE header is also what
	// tells the signature and the manifest how to treat the file, so it is read when one
	// of those sections is enabled too.
	const DWORD secPE  = SECT_PE | SECT_NET | SECT_SIGN | SECT_MANIFEST;
	const DWORD secVer = SECT_VERSION | SECT_CHECKS;

	if (!bDir)
	{
		if (g_Cfg.sections & secPE) AddPESections(&rep, szFilePath, qSize, &pei);

		if (g_Cfg.sections & SECT_SIGN) AddSignatureSection(&rep, szFilePath, pei.isPE, pei.certTable);

		if (pei.isPE && (g_Cfg.sections & SECT_MANIFEST)) AddManifestSection(&rep, szFilePath, pei.isDll);
	}

	void *pData    = NULL;
	DWORD dwLength = 0;

	if (!bDir && (g_Cfg.sections & secVer))
	{
		DWORD dwHandle = 0; // ignored by GetFileVersionInfo

		dwLength = GetFileVersionInfoSizeW(szFilePath, &dwHandle);

		if (dwLength)
		{
			pData = MAlloc(dwLength);

			if (pData != NULL && !GetFileVersionInfoW(szFilePath, 0, dwLength, pData))
			{
				MFree(pData);
				pData = NULL;
			}
		}
	}

	// The fixed part and the strings are shown separately: a damaged fixed part (or none at
	// all) does not hide the strings of the resource.
	bool bVersion = false;

	if (pData != NULL)
	{
		bVersion = AddFixedSection(&rep, pData, dwLength, &vi);

		if (AddStringTablesRaw(&rep, pData, dwLength, &vi) != 0)
		{
			bVersion = true;
		}
		else
		{
			const size_t before = rep.n;

			AddKnownStringsFallback(&rep, pData, dwLength);

			if (rep.n != before) bVersion = true;
		}
	}

	if (bVersion)
	{
		AddChecks(&rep, &vi, szFileName);
	}
	else
	{
		RepSection(&rep, T(L"Version resource"), SECT_VERSION);
		RepText(&rep, T(L"No version information available"));
	}

	MFree(pData);

	// only the sections that are enabled in the configuration
	RepFilter(&rep, g_Cfg.sections);

	if (rep.n == 0)
	{
		RepText(&rep, T(L"Nothing to show: no section is enabled in the configuration"));
	}

	// The report is complete only if everything that was needed could be allocated.
	if (MemFailed()) MsgBox(T(L"Not enough memory: the information shown may be incomplete"), szFileName, TRUE);

	bool           bHashed = false;
	const wchar_t *pszSel  = NULL;

	for (;;)
	{
		if (ShowReport(&rep, szFileName, !bDir && !bHashed, pszSel) != ID_HASH) break;

		MemFailReset();

		const int hr = ComputeHashes(&rep, szFilePath, qSize);

		if (hr == 0)
		{
			bHashed = true;
			pszSel  = T(L"Hashes");

			// some line of the Hashes section (or an algorithm) may be missing for lack of memory
			if (MemFailed()) MsgBox(T(L"Not enough memory: some of the information may be missing"), szFileName, TRUE);
		}
		else if (hr == 2)
		{
			if (MemFailed()) MsgBox(T(L"Not enough memory"), szFileName, TRUE);
			else             MsgBox(T(L"The hashes could not be calculated"), szFileName, TRUE);
		}

		g_Info.AdvControl(&PLUGIN_GUID, ACTL_REDRAWALL, 0, NULL);
	}

	RepFree(&rep);
}

/******************************************************************************
*  Panel columns (content fields): names and paths
******************************************************************************/

enum
{
	F_NONE = -1,
	F_VERSION, F_PRODVER, F_DESC, F_COMPANY, F_PRODUCT, F_ORIG,
	F_MACHINE, F_TYPE, F_NET, F_COMPILED, F_SIG, F_SIGNER,
	F_COUNT
};

// The title of a custom column (C0 ... C9) of a panel mode is the name of the field
static const struct FIELDNAME
{
	const wchar_t *name;
	int            field;
} FieldNames[] =
{
	{ L"Version",          F_VERSION  },
	{ L"FileVersion",      F_VERSION  },
	{ L"ProductVersion",   F_PRODVER  },
	{ L"Description",      F_DESC     },
	{ L"FileDescription",  F_DESC     },
	{ L"Company",          F_COMPANY  },
	{ L"CompanyName",      F_COMPANY  },
	{ L"Product",          F_PRODUCT  },
	{ L"ProductName",      F_PRODUCT  },
	{ L"OriginalName",     F_ORIG     },
	{ L"OriginalFilename", F_ORIG     },
	{ L"Arch",             F_MACHINE  },
	{ L"Machine",          F_MACHINE  },
	{ L"Type",             F_TYPE     },
	{ L".NET",             F_NET      },
	{ L"NET",              F_NET      },
	{ L"Compiled",         F_COMPILED },
	{ L"Signature",        F_SIG      },
	{ L"Signer",           F_SIGNER   }
};

static int ResolveField(const wchar_t *pszName)
{
	if (pszName == NULL) return F_NONE;

	for (size_t i = 0; i < ARRAYSIZE(FieldNames); i++)
	{
		if (EqualsNoCase(pszName, FieldNames[i].name)) return FieldNames[i].field;
	}

	return F_NONE;
}

// Far gives the paths as \\?\C:\dir\file or \\?\UNC\server\share\file. The functions that read
// the version resource are happier with the usual form, when it is short enough.
static const wchar_t *NtToWin32Path(const wchar_t *p, wchar_t *buf, size_t cap)
{
	if (p[0] != L'\\' || p[1] != L'\\' || p[2] != L'?' || p[3] != L'\\') return p;

	const wchar_t *rest = p + 4;
	size_t         o    = 0;

	if (rest[0] && rest[1] == L':')
	{
		// \\?\C:\...
	}
	else if (LowerAscii(rest[0]) == L'u' && LowerAscii(rest[1]) == L'n' && LowerAscii(rest[2]) == L'c' && rest[3] == L'\\')
	{
		buf[o++] = L'\\';
		buf[o++] = L'\\';
		rest    += 4;
	}
	else
	{
		return p;
	}

	const size_t len = (size_t) lstrlenW(rest);

	if (o + len + 1 > cap || o + len >= 260) return p; // too long for the usual form

	for (size_t i = 0; i <= len; i++) buf[o + i] = rest[i];

	return buf;
}

/******************************************************************************
*  Several files: reading the information, table dialog and export
******************************************************************************/

static wchar_t g_szExportDir[MAX_PATH * 2];

static void FormatNumericVersion(DWORD ms, DWORD ls, wchar_t *out) // out: at least 32 characters
{
	wsprintfW(out, L"%d.%d.%d.%d", (int) HIWORD(ms), (int) LOWORD(ms), (int) HIWORD(ls), (int) LOWORD(ls));
}

static const wchar_t *GetMachineShort(WORD m)
{
	switch (m)
	{
	case 0x014C: return L"x86";
	case 0x8664: return L"x64";
	case 0xAA64: return L"ARM64";
	case 0xA641: return L"ARM64EC";
	case 0x01C0:
	case 0x01C4: return L"ARM";
	case 0x0200: return L"IA64";
	}

	return NULL;
}

static void SigShortText(const SIGSUMMARY *s, wchar_t *out, size_t cap)
{
	const wchar_t *p = L"";

	if (s->checked)
	{
		if (s->kind == 0)                          p = T(L"none");
		else if (s->kind == 3)                     p = T(L"unknown"); // the check could not be done
		else if (s->rc == 0)                       p = s->kind == 2 ? T(L"valid (cat)") : T(L"valid");
		else if (s->rc == TRUST_E_BAD_DIGEST)      p = T(L"MODIFIED");
		else if (s->rc == CERT_E_UNTRUSTEDROOT)    p = T(L"untrusted");
		else if (s->rc == CERT_E_EXPIRED)          p = T(L"expired");
		else if (s->rc == CERT_E_REVOKED)          p = T(L"revoked");
		else                                       p = T(L"error");
	}

	CopyStr(out, cap, p);
}

// what GatherRow has to read: the version resource, the PE header, the signature
enum { GR_VERSION = 1, GR_PE = 2, GR_SIG = 4, GR_ALL = 7 };

// Collects what the table (or a panel column) needs. Returns false only when out
// of memory. For a directory nothing is read (row->attr tells it).
static bool GatherRow(const wchar_t *szPath, ROW *row, DWORD flags)
{
	ZeroBytes(row, sizeof(*row));

	row->path = (wchar_t *) MAlloc(((size_t) lstrlenW(szPath) + 1) * sizeof(wchar_t));

	if (row->path == NULL) return false;

	lstrcpyW(row->path, szPath);

	row->nameOfs = (size_t) (g_FSF.PointToName(row->path) - row->path);

	WIN32_FILE_ATTRIBUTE_DATA fad;

	if (!GetFileAttributesExW(szPath, GetFileExInfoStandard, &fad))
	{
		CopyStr(row->sig, ARRAYSIZE(row->sig), T(L"unreadable"));

		return true;
	}

	row->attr  = fad.dwFileAttributes;
	row->size  = ((ULONGLONG) fad.nFileSizeHigh << 32) | fad.nFileSizeLow;
	row->mtime = fad.ftLastWriteTime;

	if (row->attr & FILE_ATTRIBUTE_DIRECTORY) return true;

	// the usual readers, with a report that is thrown away
	REPORT  scratch;
	VERINFO vi;
	PEINFO  pei;

	ZeroBytes(&scratch, sizeof(scratch));
	ZeroBytes(&vi, sizeof(vi));
	ZeroBytes(&pei, sizeof(pei));

	if (flags & (GR_PE | GR_SIG)) AddPESections(&scratch, szPath, row->size, &pei);

	DWORD dwHandle = 0;
	DWORD dwLength = (flags & GR_VERSION) ? GetFileVersionInfoSizeW(szPath, &dwHandle) : 0;
	void *pData    = NULL;

	if (dwLength)
	{
		pData = MAlloc(dwLength);

		if (pData != NULL && !GetFileVersionInfoW(szPath, 0, dwLength, pData))
		{
			MFree(pData);
			pData = NULL;
		}
	}

	if (pData != NULL)
	{
		// a damaged fixed part does not hide the strings
		AddFixedSection(&scratch, pData, dwLength, &vi);
		AddStringTablesRaw(&scratch, pData, dwLength, &vi);
	}

	MFree(pData);
	RepFree(&scratch);

	if (!vi.fileVer[0] && vi.hasFixed) FormatNumericVersion(vi.fvMS, vi.fvLS, vi.fileVer);
	if (!vi.prodVer[0] && vi.hasFixed) FormatNumericVersion(vi.pvMS, vi.pvLS, vi.prodVer);

	CopyStr(row->fileVer,  ARRAYSIZE(row->fileVer),  vi.fileVer);
	CopyStr(row->prodVer,  ARRAYSIZE(row->prodVer),  vi.prodVer);
	CopyStr(row->desc,     ARRAYSIZE(row->desc),     vi.desc);
	CopyStr(row->company,  ARRAYSIZE(row->company),  vi.company);
	CopyStr(row->product,  ARRAYSIZE(row->product),  vi.product);
	CopyStr(row->origName, ARRAYSIZE(row->origName), vi.origName);

	if (pei.isPE)
	{
		const wchar_t *m = GetMachineShort(pei.machine);

		if (m != NULL)        CopyStr(row->machine, ARRAYSIZE(row->machine), m);
		else if (pei.machine) wsprintfW(row->machine, L"0x%04X", (unsigned) pei.machine);

		CopyStr(row->type, ARRAYSIZE(row->type), pei.isDll ? L"DLL" : (pei.isSys ? L"SYS" : L"EXE"));

		row->stamp    = pei.stamp;
		row->hasStamp = pei.hasStamp;
		row->repro    = pei.repro;

		if (pei.managed) CopyStr(row->managed, ARRAYSIZE(row->managed), pei.target);

		if (flags & GR_SIG)
		{
			SIGSUMMARY ss;

			GetSignatureSummary(szPath, true, pei.certTable, &ss);

			SigShortText(&ss, row->sig, ARRAYSIZE(row->sig));

			if (ss.haveSigner) CopyStr(row->signer, ARRAYSIZE(row->signer), ss.si.subject);
		}
	}

	return true;
}

static void ShowReadProgress(size_t i, size_t n, const wchar_t *pszName)
{
	wchar_t        sz[160];
	wchar_t        nm[64];
	const wchar_t *Msg[3];

	wsprintfW(sz, T(L"Reading %u of %u  (Esc to cancel)"), (unsigned) (i + 1), (unsigned) n);
	CopyStr(nm, ARRAYSIZE(nm), pszName);

	Msg[0] = PLUGIN_TITLE;
	Msg[1] = sz;
	Msg[2] = nm;

	// no buttons: Far shows the message and goes on
	g_Info.Message(&PLUGIN_GUID, NULL, FMSG_LEFTALIGN, NULL, Msg, ARRAYSIZE(Msg), 0);
}

// --- dialog ------------------------------------------------------------------------

enum
{
	TID_BOX = 0,
	TID_HEAD,
	TID_LIST,
	TID_SEP,
	TID_COPY,
	TID_SAVE,
	TID_CLOSE,
	TID_COUNT
};

static intptr_t g_tblSel = 0;

static void TableStoreSelection(HANDLE hDlg)
{
	FarListPos pos;

	pos.StructSize = sizeof(pos);
	pos.SelectPos  = g_tblSel;
	pos.TopPos     = 0;

	g_Info.SendDlgMessage(hDlg, DM_LISTGETCURPOS, TID_LIST, &pos);

	g_tblSel = pos.SelectPos;
}

static intptr_t WINAPI TableDlgProc(HANDLE hDlg, intptr_t Msg, intptr_t Param1, void *Param2)
{
	if (Msg == DN_BTNCLICK && Param1 == TID_COPY)
	{
		DoCopy(hDlg, TID_COPY);

		return TRUE;
	}

	if (Msg == DN_CONTROLINPUT)
	{
		const INPUT_RECORD *rec = (const INPUT_RECORD *) Param2;

		if (rec != NULL && rec->EventType == KEY_EVENT && rec->Event.KeyEvent.bKeyDown)
		{
			const WORD  vk   = rec->Event.KeyEvent.wVirtualKeyCode;
			const DWORD ctl  = rec->Event.KeyEvent.dwControlKeyState;
			const bool  ctrl = (ctl & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED)) != 0;
			const bool  alt  = (ctl & (LEFT_ALT_PRESSED | RIGHT_ALT_PRESSED)) != 0;

			if (!alt && ((vk == VK_F5 && !ctrl) || (ctrl && (vk == 'C' || vk == VK_INSERT))))
			{
				DoCopy(hDlg, TID_COPY);

				return TRUE;
			}

			if (vk == VK_F2 && !ctrl && !alt)
			{
				TableStoreSelection(hDlg);
				g_Info.SendDlgMessage(hDlg, DM_CLOSE, TID_SAVE, NULL);

				return TRUE;
			}

			if (vk == VK_RETURN && Param1 == TID_LIST && !ctrl && !alt)
			{
				TableStoreSelection(hDlg);
				g_Info.SendDlgMessage(hDlg, DM_CLOSE, TID_LIST, NULL);

				return TRUE;
			}
		}
		else if (rec != NULL && rec->EventType == MOUSE_EVENT && Param1 == TID_LIST &&
			(rec->Event.MouseEvent.dwEventFlags & DOUBLE_CLICK))
		{
			TableStoreSelection(hDlg);
			g_Info.SendDlgMessage(hDlg, DM_CLOSE, TID_LIST, NULL);

			return TRUE;
		}
	}

	return g_Info.DefDlgProc(hDlg, Msg, Param1, Param2);
}

// Returns 0: closed, 1: open the details of the row *pSel, 2: save the table
static int ShowTable(const ROW *rows, size_t n, const wchar_t *pszTitle, intptr_t *pSel)
{
	int      result = 0;
	intptr_t farW   = 80;
	intptr_t farH   = 25;
	SMALL_RECT rc;

	// What fails to be allocated while the lines are prepared is reported below (what failed
	// while the rows were read has already been reported by the caller)
	MemFailReset();

	ZeroBytes(&rc, sizeof(rc));

	if (g_Info.AdvControl(&PLUGIN_GUID, ACTL_GETFARRECT, 0, &rc))
	{
		const intptr_t w = rc.Right - rc.Left + 1;
		const intptr_t h = rc.Bottom - rc.Top + 1;

		if (w >= 40 && h >= 10) { farW = w; farH = h; }
	}

	// The columns that do not fit are dropped, the least important first
	static const int Cols8[] = { C_NAME, C_FILEVER, C_MACHINE, C_TYPE, C_NET, C_SIG, C_SIZE, C_MODIFIED };
	static const int Cols7[] = { C_NAME, C_FILEVER, C_MACHINE, C_TYPE, C_NET, C_SIG, C_SIZE };
	static const int Cols6[] = { C_NAME, C_FILEVER, C_MACHINE, C_TYPE, C_SIG, C_SIZE };
	static const int Cols4[] = { C_NAME, C_FILEVER, C_MACHINE, C_SIG };
	static const int *const Sets[4]   = { Cols8, Cols7, Cols6, Cols4 };
	static const int        Counts[4] = { 8, 7, 6, 4 };

	const intptr_t maxW    = farW - 4 < 40 ? 40 : farW - 4;     // the widest dialog
	const size_t   maxText = (size_t) (maxW - 13);               // see ShowReport for the margins

	LINES lines;

	ZeroBytes(&lines, sizeof(lines));

	for (int k = 0; k < 4; k++)
	{
		LinesFree(&lines);
		BuildTable(rows, n, Sets[k], Counts[k], maxText, &lines);

		if (lines.maxLen <= maxText) break;
	}

	const intptr_t W = Clamp((intptr_t) lines.maxLen + 13, 70, maxW);

	const intptr_t H = Clamp((intptr_t) n + 7, 12, farH - 2 < 10 ? 10 : farH - 2);

	STRBUF clip;
	ZeroBytes(&clip, sizeof(clip));
	BuildDelimited(rows, n, L'\t', false, &clip);

	const size_t count = lines.n > 0 ? lines.n - 1 : 0; // the first line is the header

	FarListItem *items = (FarListItem *) MAlloc((count ? count : 1) * sizeof(FarListItem));

	const bool bShown = items != NULL && lines.n > 0;

	// The table is shown anyway when it can be, but never as if it were complete
	if (!bShown || MemFailed())
	{
		MsgBox(bShown ? T(L"Not enough memory: the information shown may be incomplete") : T(L"Not enough memory"), pszTitle, TRUE);
	}

	if (bShown)
	{
		for (size_t i = 0; i < count; i++)
		{
			items[i].Flags = (intptr_t) i == *pSel ? LIF_SELECTED : LIF_NONE;
			items[i].Text  = lines.a[i + 1].text;
		}

		FarList list;

		list.StructSize  = sizeof(FarList);
		list.ItemsNumber = count;
		list.Items       = items;

		FarDialogItem di[TID_COUNT];

		ZeroBytes(di, sizeof(di));

		di[TID_BOX].Type = DI_DOUBLEBOX;
		di[TID_BOX].X1   = 3;
		di[TID_BOX].Y1   = 1;
		di[TID_BOX].X2   = W - 4;
		di[TID_BOX].Y2   = H - 2;
		di[TID_BOX].Data = pszTitle;

		di[TID_HEAD].Type = DI_TEXT;
		di[TID_HEAD].X1   = 5;
		di[TID_HEAD].Y1   = 2;
		di[TID_HEAD].Y2   = 2;
		di[TID_HEAD].Data = lines.a[0].text;

		di[TID_LIST].Type      = DI_LISTBOX;
		di[TID_LIST].X1        = 4;
		di[TID_LIST].Y1        = 3;
		di[TID_LIST].X2        = W - 5;
		di[TID_LIST].Y2        = H - 5;
		di[TID_LIST].ListItems = &list;
		di[TID_LIST].Flags     = DIF_LISTNOBOX | DIF_LISTNOCLOSE | DIF_FOCUS;

		di[TID_SEP].Type  = DI_TEXT;
		di[TID_SEP].X1    = -1;
		di[TID_SEP].Y1    = H - 4;
		di[TID_SEP].Y2    = H - 4;
		di[TID_SEP].Flags = DIF_SEPARATOR;

		di[TID_COPY].Type  = DI_BUTTON;
		di[TID_COPY].Y1    = H - 3;
		di[TID_COPY].Y2    = H - 3;
		di[TID_COPY].Flags = DIF_CENTERGROUP | DIF_BTNNOCLOSE;
		di[TID_COPY].Data  = T(L"Copy (F5)");

		di[TID_SAVE].Type  = DI_BUTTON;
		di[TID_SAVE].Y1    = H - 3;
		di[TID_SAVE].Y2    = H - 3;
		di[TID_SAVE].Flags = DIF_CENTERGROUP;
		di[TID_SAVE].Data  = T(L"Save (F2)");

		di[TID_CLOSE].Type  = DI_BUTTON;
		di[TID_CLOSE].Y1    = H - 3;
		di[TID_CLOSE].Y2    = H - 3;
		di[TID_CLOSE].Flags = DIF_CENTERGROUP | DIF_DEFAULTBUTTON;
		di[TID_CLOSE].Data  = T(L"Close");

		g_pszClipText = clip.p;
		g_tblSel      = *pSel;

		HANDLE hDlg = g_Info.DialogInit(&PLUGIN_GUID, &PLUGIN_TABLE_GUID, -1, -1, W, H, NULL, di, TID_COUNT, 0, FDLG_NONE, TableDlgProc, NULL);

		if (hDlg != INVALID_HANDLE_VALUE)
		{
			const intptr_t rc2 = g_Info.DialogRun(hDlg);

			if (rc2 == TID_LIST) result = 1;
			if (rc2 == TID_SAVE) result = 2;

			g_Info.DialogFree(hDlg);
		}

		g_pszClipText = NULL;
		*pSel         = g_tblSel;
	}

	MFree(items);
	MFree(clip.p);
	LinesFree(&lines);

	return result;
}

// --- export ------------------------------------------------------------------------

static bool EndsWithNoCase(const wchar_t *s, const wchar_t *suffix)
{
	const int ls = lstrlenW(s);
	const int lf = lstrlenW(suffix);

	return ls >= lf && EqualsNoCase(s + ls - lf, suffix);
}

static bool WriteUtf8File(const wchar_t *szPath, const wchar_t *text, size_t len)
{
	const int bytes = len ? WideCharToMultiByte(CP_UTF8, 0, text, (int) len, NULL, 0, NULL, NULL) : 0;
	BYTE     *buf   = (BYTE *) MAlloc((size_t) bytes + 3);

	if (buf == NULL) return false;

	buf[0] = 0xEF; // byte order mark: Notepad, Excel and Far recognize the UTF-8 text
	buf[1] = 0xBB;
	buf[2] = 0xBF;

	if (bytes > 0) WideCharToMultiByte(CP_UTF8, 0, text, (int) len, (LPSTR) buf + 3, bytes, NULL, NULL);

	HANDLE h = CreateFileW(szPath, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
	bool   ok = false;

	if (h != INVALID_HANDLE_VALUE)
	{
		DWORD written = 0;

		ok = WriteFile(h, buf, (DWORD) bytes + 3, &written, NULL) && written == (DWORD) bytes + 3;

		CloseHandle(h);
	}

	MFree(buf);

	return ok;
}

static void SaveTable(const ROW *rows, size_t n)
{
	wchar_t szDef[MAX_PATH * 2 + 32];
	wchar_t szName[MAX_PATH * 2 + 32];
	wchar_t szFull[MAX_PATH * 2 + 32];

	CopyStr(szDef, ARRAYSIZE(szDef), g_szExportDir);

	if (szDef[0]) g_FSF.AddEndSlash(szDef);

	lstrcatW(szDef, L"VersionInfo.csv");

	if (!g_Info.InputBox(&PLUGIN_GUID, &PLUGIN_INPUT_GUID, T(L"Save table"),
			T(L"File name  (.csv: spreadsheet, .tsv: tab separated, other: text)"),
			L"MPVersionInfoSave", szDef, szName, ARRAYSIZE(szName), NULL,
			FIB_BUTTONS | FIB_EDITPATH | FIB_EXPANDENV | FIB_NOUSELASTHISTORY))
	{
		return;
	}

	if (!szName[0]) return;

	const DWORD got = GetFullPathNameW(szName, ARRAYSIZE(szFull), szFull, NULL);

	if (!got || got >= ARRAYSIZE(szFull))
	{
		MsgBox(T(L"Invalid file name"), T(L"Save table"), TRUE);
		return;
	}

	if (GetFileAttributesW(szFull) != INVALID_FILE_ATTRIBUTES)
	{
		const wchar_t *Msg[3] = { T(L"Save table"), szFull, T(L"The file already exists. Overwrite it?") };

		if (g_Info.Message(&PLUGIN_GUID, NULL, FMSG_WARNING | FMSG_LEFTALIGN | FMSG_MB_YESNO, NULL, Msg, ARRAYSIZE(Msg), 0) != 0)
		{
			return;
		}
	}

	STRBUF out;

	ZeroBytes(&out, sizeof(out));

	if (EndsWithNoCase(szFull, L".csv"))
	{
		// the list separator of the user's locale, as the spreadsheet expects it
		wchar_t sep[8];

		if (GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SLIST, sep, ARRAYSIZE(sep)) <= 1 || sep[0] == L'\0')
		{
			sep[0] = L',';
		}

		BuildDelimited(rows, n, sep[0], true, &out);
	}
	else if (EndsWithNoCase(szFull, L".tsv"))
	{
		BuildDelimited(rows, n, L'\t', true, &out);
	}
	else
	{
		BuildTextTable(rows, n, &out);
	}

	if (out.p != NULL && WriteUtf8File(szFull, out.p, out.len))
	{
		wchar_t sz[160];

		wsprintfW(sz, T(L"%u files saved"), (unsigned) n);
		MsgBox(sz, szFull);
	}
	else
	{
		MsgBox(T(L"The file cannot be written"), szFull, TRUE);
	}

	MFree(out.p);
}

// Reads all the files, then shows the table; Enter opens the details of a file
static void ProcessFileList(const NAMELIST *nl)
{
	MemFailReset();

	// the size is checked: a multiplication that overflows would give a block that is too small
	ROW *rows = nl->n <= (size_t) -1 / sizeof(ROW) ? (ROW *) MAlloc(nl->n * sizeof(ROW)) : NULL;

	if (rows == NULL)
	{
		MsgBox(T(L"Not enough memory"), PLUGIN_TITLE, TRUE);

		return;
	}

	size_t count     = 0;
	bool   cancelled = false;
	bool   outOfMem  = false;
	DWORD  lastTick  = 0;

	for (size_t i = 0; i < nl->n; i++)
	{
		const DWORD now = GetTickCount();

		if (i == 0 || now - lastTick >= 100)
		{
			ShowReadProgress(i, nl->n, g_FSF.PointToName(nl->a[i]));

			lastTick = now;
		}

		if (GetAsyncKeyState(VK_ESCAPE) & 0x8000)
		{
			cancelled = true;
			break;
		}

		if (!GatherRow(nl->a[i], &rows[count], g_Cfg.tableSig ? GR_ALL : (GR_VERSION | GR_PE)))
		{
			outOfMem = true;
			break;
		}

		count++;
	}

	// A table that lacks files, or has empty cells, because the memory ran out is reported
	// as such: it is never shown as if it were complete.
	if (!cancelled && outOfMem)
	{
		wchar_t szMsg[160];

		wsprintfW(szMsg, T(L"Not enough memory: only %u of %u files were read"), (unsigned) count, (unsigned) nl->n);
		MsgBox(szMsg, PLUGIN_TITLE, TRUE);
	}
	else if (!cancelled && MemFailed())
	{
		MsgBox(T(L"Not enough memory: some of the information may be missing"), PLUGIN_TITLE, TRUE);
	}

	if (!cancelled && count > 0)
	{
		wchar_t  szTitle[160];
		intptr_t sel = 0;

		wsprintfW(szTitle, T(L"Version Info: %u files"), (unsigned) count);

		for (;;)
		{
			const int action = ShowTable(rows, count, szTitle, &sel);

			if (action == 1)
			{
				if (sel >= 0 && (size_t) sel < count)
				{
					ProcessFile(rows[sel].path, rows[sel].path + rows[sel].nameOfs);
				}

				g_Info.AdvControl(&PLUGIN_GUID, ACTL_REDRAWALL, 0, NULL);
			}
			else if (action == 2)
			{
				SaveTable(rows, count);

				g_Info.AdvControl(&PLUGIN_GUID, ACTL_REDRAWALL, 0, NULL);
			}
			else
			{
				break;
			}
		}
	}
	else
	{
		g_Info.AdvControl(&PLUGIN_GUID, ACTL_REDRAWALL, 0, NULL); // removes the progress message
	}

	for (size_t i = 0; i < count; i++) MFree(rows[i].path);

	MFree(rows);
}

/******************************************************************************
*  Panel columns (content fields): reading and delivery
******************************************************************************/

// What GetContentDataW gives to Far has to stay valid until FreeContentDataW. Far
// overwrites the Instance field of the structure before every call, so the data is
// kept in a list, found again by the Values array (the same one in both calls).
struct CONTENTCTX
{
	CONTENTCTX                *next;
	const wchar_t *const      *key;
	ROW                        row;
	wchar_t                    compiled[40];
};

static CONTENTCTX *g_pContent = NULL;
static SRWLOCK     g_ContentLock = SRWLOCK_INIT;

static const wchar_t *GetFieldValue(CONTENTCTX *c, int field)
{
	switch (field)
	{
	case F_VERSION: return c->row.fileVer;
	case F_PRODVER: return c->row.prodVer;
	case F_DESC:    return c->row.desc;
	case F_COMPANY: return c->row.company;
	case F_PRODUCT: return c->row.product;
	case F_ORIG:    return c->row.origName;
	case F_MACHINE: return c->row.machine;
	case F_TYPE:    return c->row.type;
	case F_NET:     return c->row.managed;
	case F_SIG:     return c->row.sig;
	case F_SIGNER:  return c->row.signer;

	case F_COMPILED:
		if (c->row.hasStamp)
		{
			FormatStampIso(c->row.stamp, c->compiled);

			if (c->row.repro) lstrcatW(c->compiled, L"*"); // deterministic build: not a real date
		}

		return c->compiled;
	}

	return L"";
}

/******************************************************************************
*  Configuration: language, sections shown, options
******************************************************************************/

struct LANGINFO
{
	wchar_t code[16];
	wchar_t name[48];
};

// directory of the plugin, with the trailing backslash
static void GetPluginDir(wchar_t *out, size_t cap)
{
	out[0] = L'\0';

	if (g_Info.ModuleName == NULL) return;

	CopyStr(out, cap, g_Info.ModuleName);

	size_t n = (size_t) lstrlenW(out);

	while (n > 0 && out[n - 1] != L'\\' && out[n - 1] != L'/') n--;

	out[n] = L'\0';
}

// a whole text file (UTF-8 or UTF-16, up to 1 MB) as a new string
static wchar_t *ReadTextFile(const wchar_t *szPath)
{
	HANDLE h = CreateFileW(szPath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

	if (h == INVALID_HANDLE_VALUE) return NULL;

	wchar_t       *res = NULL;
	LARGE_INTEGER  sz;

	if (GetFileSizeEx(h, &sz) && sz.QuadPart > 0 && sz.QuadPart <= (1 << 20))
	{
		const DWORD n   = (DWORD) sz.QuadPart;
		BYTE       *buf = (BYTE *) MAlloc((size_t) n + 2);
		DWORD       got = 0;

		if (buf != NULL && ReadFile(h, buf, n, &got, NULL) && got == n)
		{
			const BYTE *d   = buf;
			DWORD       len = n;

			if (len >= 3 && d[0] == 0xEF && d[1] == 0xBB && d[2] == 0xBF) { d += 3; len -= 3; }

			if (len >= 2 && d[0] == 0xFF && d[1] == 0xFE)
			{
				const size_t cch = (len - 2) / 2;

				res = (wchar_t *) MAlloc((cch + 1) * sizeof(wchar_t));

				if (res != NULL)
				{
					for (size_t i = 0; i < cch; i++) res[i] = (wchar_t) Rd16(d + 2 + 2 * i);
				}
			}
			else
			{
				const int cch = MultiByteToWideChar(CP_UTF8, 0, (LPCSTR) d, (int) len, NULL, 0);

				if (cch > 0)
				{
					res = (wchar_t *) MAlloc(((size_t) cch + 1) * sizeof(wchar_t));

					if (res != NULL) MultiByteToWideChar(CP_UTF8, 0, (LPCSTR) d, (int) len, res, cch);
				}
			}
		}

		MFree(buf);
	}

	CloseHandle(h);

	return res;
}

// the languages found next to the plugin: MPVersionInfo_<code>.lng
static size_t EnumLanguages(LANGINFO *list, size_t max)
{
	wchar_t szDir[MAX_PATH * 2];

	GetPluginDir(szDir, ARRAYSIZE(szDir));

	if (!szDir[0]) return 0;

	wchar_t szPat[MAX_PATH * 2 + 32];

	CopyStr(szPat, ARRAYSIZE(szPat), szDir);
	lstrcatW(szPat, L"MPVersionInfo_*.lng");

	WIN32_FIND_DATAW fd;
	size_t           n = 0;
	HANDLE           h = FindFirstFileW(szPat, &fd);

	if (h == INVALID_HANDLE_VALUE) return 0;

	do
	{
		if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;

		// the pattern *.lng also matches the short (8.3) names of files like "x.lngbak"
		if (!EndsWithNoCase(fd.cFileName, L".lng")) continue;

		const size_t total = (size_t) lstrlenW(fd.cFileName);
		const size_t clen  = total > 18 ? total - 18 : 0; // "MPVersionInfo_" + ".lng"

		if (clen == 0 || clen >= ARRAYSIZE(list[n].code)) continue;

		LANGINFO *li = &list[n];

		for (size_t i = 0; i < clen; i++) li->code[i] = LowerAscii(fd.cFileName[14 + i]);

		li->code[clen] = L'\0';

		if (StrEqW(li->code, L"en")) continue; // English is always in the list

		CopyStr(li->name, ARRAYSIZE(li->name), li->code);

		wchar_t szPath[MAX_PATH * 2 + 64];

		CopyStr(szPath, ARRAYSIZE(szPath), szDir);
		lstrcatW(szPath, fd.cFileName);

		wchar_t *txt = ReadTextFile(szPath);

		if (txt != NULL)
		{
			wchar_t hdrCode[16];
			wchar_t hdrName[48];

			ParseLng(txt, false, hdrCode, ARRAYSIZE(hdrCode), hdrName, ARRAYSIZE(hdrName));

			if (hdrName[0]) CopyStr(li->name, ARRAYSIZE(li->name), hdrName);

			MFree(txt);
		}

		n++;
	} while (n < max && FindNextFileW(h, &fd));

	FindClose(h);

	return n;
}

// two letters (ISO 639-1) of the display language of Windows
static void SystemLangCode(wchar_t *out, size_t cap)
{
	wchar_t sz[16];

	if (GetLocaleInfoW(GetUserDefaultUILanguage(), LOCALE_SISO639LANGNAME, sz, ARRAYSIZE(sz)) > 1) CopyStr(out, cap, sz);
	else                                                                                           CopyStr(out, cap, L"en");

	for (wchar_t *p = out; *p; p++) *p = LowerAscii(*p);
}

// Reads MPVersionInfo_<code>.lng from the folder of the plugin; false if there is none
static bool LoadLanguageFile(const wchar_t *pszCode)
{
	wchar_t szPath[MAX_PATH * 2 + 64];

	GetPluginDir(szPath, ARRAYSIZE(szPath));

	if (!szPath[0]) return false;

	lstrcatW(szPath, L"MPVersionInfo_");
	lstrcatW(szPath, pszCode);
	lstrcatW(szPath, L".lng");

	wchar_t *txt = ReadTextFile(szPath);

	if (txt == NULL) return false;

	ParseLng(txt, true, NULL, 0, NULL, 0);

	MFree(txt);

	return true;
}

// "auto": the language of Windows. Without a file for the language, the English file
// (MPVersionInfo_en.lng, optional) is used, and without it the texts of the program.
static void LoadLanguage(const wchar_t *pszCode)
{
	TransClear();

	wchar_t code[16];

	if (EqualsNoCase(pszCode, L"auto")) SystemLangCode(code, ARRAYSIZE(code));
	else                                CopyStr(code, ARRAYSIZE(code), pszCode);

	if (code[0] && !EqualsNoCase(code, L"en") && LoadLanguageFile(code)) return;

	TransClear(); // a partial or missing file: nothing of it is kept

	LoadLanguageFile(L"en");
}

// --- settings kept by Far ---------------------------------------------------------

static bool SettingsOpen(HANDLE *ph)
{
	FarSettingsCreate c;

	ZeroBytes(&c, sizeof(c));

	c.StructSize = sizeof(c);
	c.Guid       = PLUGIN_GUID;
	c.Handle     = INVALID_HANDLE_VALUE;

	if (!g_Info.SettingsControl(INVALID_HANDLE_VALUE, SCTL_CREATE, PSL_ROAMING, &c) ||
		c.Handle == INVALID_HANDLE_VALUE || c.Handle == NULL)
	{
		return false;
	}

	*ph = c.Handle;

	return true;
}

static void SettingsClose(HANDLE h)
{
	g_Info.SettingsControl(h, SCTL_FREE, 0, NULL);
}

static bool SettingsGetNumber(HANDLE h, const wchar_t *pszName, unsigned long long *pv)
{
	FarSettingsItem it;

	ZeroBytes(&it, sizeof(it));

	it.StructSize = sizeof(it);
	it.Root       = 0;
	it.Name       = pszName;
	it.Type       = FST_QWORD;

	if (!g_Info.SettingsControl(h, SCTL_GET, 0, &it)) return false;

	*pv = it.Number;

	return true;
}

static bool SettingsGetString(HANDLE h, const wchar_t *pszName, wchar_t *out, size_t cap)
{
	FarSettingsItem it;

	ZeroBytes(&it, sizeof(it));

	it.StructSize = sizeof(it);
	it.Root       = 0;
	it.Name       = pszName;
	it.Type       = FST_STRING;

	if (!g_Info.SettingsControl(h, SCTL_GET, 0, &it) || it.String == NULL) return false;

	CopyStr(out, cap, it.String);

	return true;
}

static void SettingsSetNumber(HANDLE h, const wchar_t *pszName, unsigned long long v)
{
	FarSettingsItem it;

	ZeroBytes(&it, sizeof(it));

	it.StructSize = sizeof(it);
	it.Root       = 0;
	it.Name       = pszName;
	it.Type       = FST_QWORD;
	it.Number     = v;

	g_Info.SettingsControl(h, SCTL_SET, 0, &it);
}

static void SettingsSetString(HANDLE h, const wchar_t *pszName, const wchar_t *pszValue)
{
	FarSettingsItem it;

	ZeroBytes(&it, sizeof(it));

	it.StructSize = sizeof(it);
	it.Root       = 0;
	it.Name       = pszName;
	it.Type       = FST_STRING;
	it.String     = pszValue;

	g_Info.SettingsControl(h, SCTL_SET, 0, &it);
}

static void LoadConfig()
{
	HANDLE h;

	if (SettingsOpen(&h))
	{
		unsigned long long v;
		wchar_t            sz[16];

		if (SettingsGetString(h, L"Language", sz, ARRAYSIZE(sz)) && sz[0]) CopyStr(g_Cfg.lang, ARRAYSIZE(g_Cfg.lang), sz);

		if (SettingsGetNumber(h, L"Sections", &v))        g_Cfg.sections   = (DWORD) v & SECT_ALL;
		if (SettingsGetNumber(h, L"TableSignatures", &v)) g_Cfg.tableSig   = v != 0;
		if (SettingsGetNumber(h, L"CheckRevocation", &v)) g_Cfg.revocation = v != 0;

		SettingsClose(h);
	}

	if (!g_Cfg.sections) g_Cfg.sections = SECT_FILE;

	LoadLanguage(g_Cfg.lang);
}

static void SaveConfig()
{
	HANDLE h;

	if (SettingsOpen(&h))
	{
		SettingsSetString(h, L"Language", g_Cfg.lang);
		SettingsSetNumber(h, L"Sections", g_Cfg.sections);
		SettingsSetNumber(h, L"TableSignatures", g_Cfg.tableSig ? 1 : 0);
		SettingsSetNumber(h, L"CheckRevocation", g_Cfg.revocation ? 1 : 0);

		SettingsClose(h);
	}
}

// --- the dialog -----------------------------------------------------------------------

enum
{
	CFG_BOX = 0,
	CFG_LANGTXT,
	CFG_LANG,
	CFG_SEP1,
	CFG_SEC_FILE,
	CFG_SEC_PE,
	CFG_SEC_NET,
	CFG_SEC_SIGN,
	CFG_SEC_MANIFEST,
	CFG_SEC_VERSION,
	CFG_SEC_CHECKS,
	CFG_SEP2,
	CFG_TABLESIG,
	CFG_REVOC,
	CFG_SEP3,
	CFG_OK,
	CFG_CANCEL,
	CFG_COUNT
};

// Returns true if the configuration was changed
static bool ShowConfigDialog()
{
	LANGINFO langs[24];
	size_t   nl = EnumLanguages(langs, ARRAYSIZE(langs));

	// the list: Auto, English, then the .lng files that were found
	FarListItem items[2 + ARRAYSIZE(langs)];

	ZeroBytes(items, sizeof(items));

	items[0].Text = T(L"Auto (language of Windows)");
	items[1].Text = L"English";

	for (size_t i = 0; i < nl; i++) items[2 + i].Text = langs[i].name;

	size_t sel = 0;

	if (EqualsNoCase(g_Cfg.lang, L"auto"))    sel = 0;
	else if (EqualsNoCase(g_Cfg.lang, L"en")) sel = 1;
	else
	{
		for (size_t i = 0; i < nl; i++)
		{
			if (EqualsNoCase(g_Cfg.lang, langs[i].code)) sel = 2 + i;
		}
	}

	items[sel].Flags = LIF_SELECTED;

	FarList list;

	list.StructSize  = sizeof(FarList);
	list.ItemsNumber = 2 + nl;
	list.Items       = items;

	const intptr_t W = 74;
	const intptr_t H = 21;

	FarDialogItem di[CFG_COUNT];

	ZeroBytes(di, sizeof(di));

	di[CFG_BOX].Type = DI_DOUBLEBOX;
	di[CFG_BOX].X1   = 3;
	di[CFG_BOX].Y1   = 1;
	di[CFG_BOX].X2   = W - 4;
	di[CFG_BOX].Y2   = H - 2;
	di[CFG_BOX].Data = T(L"Version Info: configuration");

	di[CFG_LANGTXT].Type = DI_TEXT;
	di[CFG_LANGTXT].X1   = 5;
	di[CFG_LANGTXT].Y1   = 2;
	di[CFG_LANGTXT].Y2   = 2;
	di[CFG_LANGTXT].Data = T(L"Language:");

	di[CFG_LANG].Type      = DI_COMBOBOX;
	di[CFG_LANG].X1        = 5 + lstrlenW(T(L"Language:")) + 1;
	di[CFG_LANG].X2        = W - 6;
	di[CFG_LANG].Y1        = 2;
	di[CFG_LANG].Y2        = 2;
	di[CFG_LANG].ListItems = &list;
	di[CFG_LANG].Flags     = DIF_DROPDOWNLIST;
	di[CFG_LANG].Data      = items[sel].Text;

	di[CFG_SEP1].Type  = DI_TEXT;
	di[CFG_SEP1].X1    = -1;
	di[CFG_SEP1].Y1    = 3;
	di[CFG_SEP1].Y2    = 3;
	di[CFG_SEP1].Flags = DIF_SEPARATOR;
	di[CFG_SEP1].Data  = T(L"Sections shown in the details");

	static const struct
	{
		int    id;
		DWORD  bit;
		const wchar_t *title;
	} Sec[] =
	{
		{ CFG_SEC_FILE,     SECT_FILE,     L"File"              },
		{ CFG_SEC_PE,       SECT_PE,       L"Executable (PE)"   },
		{ CFG_SEC_NET,      SECT_NET,      L".NET assembly"     },
		{ CFG_SEC_SIGN,     SECT_SIGN,     L"Digital signature" },
		{ CFG_SEC_MANIFEST, SECT_MANIFEST, L"Manifest"          },
		{ CFG_SEC_VERSION,  SECT_VERSION,  L"Version resource"  },
		{ CFG_SEC_CHECKS,   SECT_CHECKS,   L"Checks"            }
	};

	for (size_t i = 0; i < ARRAYSIZE(Sec); i++)
	{
		FarDialogItem *d = &di[Sec[i].id];

		d->Type     = DI_CHECKBOX;
		d->X1       = 5;
		d->Y1       = 4 + (intptr_t) i;
		d->Y2       = d->Y1;
		d->Selected = (g_Cfg.sections & Sec[i].bit) ? BSTATE_CHECKED : BSTATE_UNCHECKED;
		d->Data     = T(Sec[i].title);
	}

	di[CFG_SEP2].Type  = DI_TEXT;
	di[CFG_SEP2].X1    = -1;
	di[CFG_SEP2].Y1    = 11;
	di[CFG_SEP2].Y2    = 11;
	di[CFG_SEP2].Flags = DIF_SEPARATOR;
	di[CFG_SEP2].Data  = T(L"Options");

	di[CFG_TABLESIG].Type     = DI_CHECKBOX;
	di[CFG_TABLESIG].X1       = 5;
	di[CFG_TABLESIG].Y1       = 12;
	di[CFG_TABLESIG].Y2       = 12;
	di[CFG_TABLESIG].Selected = g_Cfg.tableSig ? BSTATE_CHECKED : BSTATE_UNCHECKED;
	di[CFG_TABLESIG].Data     = T(L"Verify the signatures in the table of several files");

	di[CFG_REVOC].Type     = DI_CHECKBOX;
	di[CFG_REVOC].X1       = 5;
	di[CFG_REVOC].Y1       = 13;
	di[CFG_REVOC].Y2       = 13;
	di[CFG_REVOC].Selected = g_Cfg.revocation ? BSTATE_CHECKED : BSTATE_UNCHECKED;
	di[CFG_REVOC].Data     = T(L"Check the revocation of certificates (online, slower)");

	di[CFG_SEP3].Type  = DI_TEXT;
	di[CFG_SEP3].X1    = -1;
	di[CFG_SEP3].Y1    = H - 4;
	di[CFG_SEP3].Y2    = H - 4;
	di[CFG_SEP3].Flags = DIF_SEPARATOR;

	di[CFG_OK].Type  = DI_BUTTON;
	di[CFG_OK].Y1    = H - 3;
	di[CFG_OK].Y2    = H - 3;
	di[CFG_OK].Flags = DIF_CENTERGROUP | DIF_DEFAULTBUTTON;
	di[CFG_OK].Data  = T(L"OK");

	di[CFG_CANCEL].Type  = DI_BUTTON;
	di[CFG_CANCEL].Y1    = H - 3;
	di[CFG_CANCEL].Y2    = H - 3;
	di[CFG_CANCEL].Flags = DIF_CENTERGROUP;
	di[CFG_CANCEL].Data  = T(L"Cancel");

	bool   changed = false;
	HANDLE hDlg    = g_Info.DialogInit(&PLUGIN_GUID, &PLUGIN_CONFIG_DIALOG_GUID, -1, -1, W, H, NULL, di, CFG_COUNT, 0, FDLG_NONE, g_Info.DefDlgProc, NULL);

	if (hDlg != INVALID_HANDLE_VALUE)
	{
		if (g_Info.DialogRun(hDlg) == CFG_OK)
		{
			DWORD sections = 0;

			for (size_t i = 0; i < ARRAYSIZE(Sec); i++)
			{
				if (g_Info.SendDlgMessage(hDlg, DM_GETCHECK, Sec[i].id, NULL) == BSTATE_CHECKED) sections |= Sec[i].bit;
			}

			if (!sections) sections = SECT_FILE; // something has to be shown

			g_Cfg.sections   = sections;
			g_Cfg.tableSig   = g_Info.SendDlgMessage(hDlg, DM_GETCHECK, CFG_TABLESIG, NULL) == BSTATE_CHECKED;
			g_Cfg.revocation = g_Info.SendDlgMessage(hDlg, DM_GETCHECK, CFG_REVOC, NULL) == BSTATE_CHECKED;

			FarListPos pos;

			pos.StructSize = sizeof(pos);
			pos.SelectPos  = (intptr_t) sel;
			pos.TopPos     = 0;

			g_Info.SendDlgMessage(hDlg, DM_LISTGETCURPOS, CFG_LANG, &pos);

			if (pos.SelectPos == 0)      CopyStr(g_Cfg.lang, ARRAYSIZE(g_Cfg.lang), L"auto");
			else if (pos.SelectPos == 1) CopyStr(g_Cfg.lang, ARRAYSIZE(g_Cfg.lang), L"en");
			else if ((size_t) pos.SelectPos - 2 < nl) CopyStr(g_Cfg.lang, ARRAYSIZE(g_Cfg.lang), langs[pos.SelectPos - 2].code);

			changed = true;
		}

		g_Info.DialogFree(hDlg);
	}

	if (changed)
	{
		SaveConfig();
		LoadLanguage(g_Cfg.lang);
	}

	return changed;
}

/******************************************************************************
*  Far Manager glue
******************************************************************************/

static PluginPanelItem *GetPanelItemCopy(FILE_CONTROL_COMMANDS cmd, intptr_t idx)
{
	const size_t sz = (size_t) g_Info.PanelControl(PANEL_ACTIVE, cmd, idx, NULL);

	if (!sz) return NULL;

	PluginPanelItem *it = (PluginPanelItem *) MAlloc(sz);

	if (it == NULL) return NULL;

	FarGetPluginPanelItem gpi;

	gpi.StructSize = sizeof(gpi);
	gpi.Size       = sz;
	gpi.Item       = it;

	g_Info.PanelControl(PANEL_ACTIVE, cmd, idx, &gpi);

	return it;
}

static wchar_t *GetPanelDirCopy()
{
	const size_t sz = (size_t) g_Info.PanelControl(PANEL_ACTIVE, FCTL_GETPANELDIRECTORY, 0, NULL);

	if (!sz) return NULL;

	FarPanelDirectory *d = (FarPanelDirectory *) MAlloc(sz);

	if (d == NULL) return NULL;

	d->StructSize = sizeof(FarPanelDirectory);

	g_Info.PanelControl(PANEL_ACTIVE, FCTL_GETPANELDIRECTORY, (intptr_t) sz, d);

	const wchar_t *name = d->Name != NULL ? d->Name : L"";
	wchar_t       *copy = (wchar_t *) MAlloc(((size_t) lstrlenW(name) + 2) * sizeof(wchar_t));

	if (copy != NULL) lstrcpyW(copy, name);

	MFree(d);

	return copy;
}

// directory + '\\' + name
static wchar_t *BuildFullPath(const wchar_t *pszDir, const wchar_t *pszName)
{
	wchar_t *p = (wchar_t *) MAlloc(((size_t) lstrlenW(pszDir) + 1 + (size_t) lstrlenW(pszName) + 1) * sizeof(wchar_t));

	if (p != NULL)
	{
		lstrcpyW(p, pszDir);

		if (p[0]) g_FSF.AddEndSlash(p);

		lstrcatW(p, pszName);
	}

	return p;
}

// one file: its details; several files: the summary table
static void ProcessNames(const NAMELIST *nl)
{
	if (nl->n == 1)      ProcessFile(nl->a[0], g_FSF.PointToName(nl->a[0]));
	else if (nl->n > 1)  ProcessFileList(nl);
}

static void ProcessPanelItem()
{
	PanelInfo PInfo;

	MemFailReset();

	PInfo.StructSize = sizeof(PanelInfo);

	if ( !g_Info.PanelControl(PANEL_ACTIVE, FCTL_GETPANELINFO, 0, &PInfo) )
	{
		return;
	}

	if ( PInfo.PanelType != PTYPE_FILEPANEL )
	{
		MsgBox(T(L"Only file panels are supported"), PLUGIN_TITLE, TRUE);

		return;
	}

	// The items of a panel of another plugin (archive, FTP, temporary panel...) are not named
	// after the files of the file system: the path built below would be wrong.
	if ( PInfo.Flags & PFLAGS_PLUGIN )
	{
		MsgBox(T(L"Plugin panels are not supported"), PLUGIN_TITLE, TRUE);

		return;
	}

	if ( !PInfo.ItemsNumber )
	{
		return;
	}

	wchar_t *pszDir = GetPanelDirCopy();

	if ( pszDir == NULL )
	{
		// no directory: either no memory or nothing to work on (the second is not an error)
		if ( MemFailed() ) MsgBox(T(L"Not enough memory"), PLUGIN_TITLE, TRUE);

		return;
	}

	CopyStr(g_szExportDir, ARRAYSIZE(g_szExportDir), pszDir);

	NAMELIST nl;

	ZeroBytes(&nl, sizeof(nl));

	// Far reports the current item as "selected" when nothing is selected: only items
	// with the PPIF_SELECTED flag count as a selection
	bool bSelected = false;

	if ( PInfo.SelectedItemsNumber > 0 )
	{
		PluginPanelItem *first = GetPanelItemCopy(FCTL_GETSELECTEDPANELITEM, 0);

		bSelected = first != NULL && (first->Flags & PPIF_SELECTED) != 0;

		MFree(first);
	}

	if ( bSelected )
	{
		size_t cnt = (size_t) PInfo.SelectedItemsNumber;

		if ( cnt > 20000 ) cnt = 20000;

		for ( size_t i = 0; i < cnt; i++ )
		{
			PluginPanelItem *it = GetPanelItemCopy(FCTL_GETSELECTEDPANELITEM, (intptr_t) i);

			if ( it != NULL && it->FileName != NULL && !(it->FileAttributes & FILE_ATTRIBUTE_DIRECTORY) )
			{
				wchar_t *pszPath = BuildFullPath(pszDir, it->FileName);

				if ( pszPath != NULL )
				{
					NlAdd(&nl, pszPath);
					MFree(pszPath);
				}
			}

			MFree(it);
		}

		if ( nl.n == 0 && !MemFailed() )
		{
			MsgBox(T(L"There are no files among the selected items"), PLUGIN_TITLE, TRUE);
		}
	}
	else
	{
		PluginPanelItem *it = GetPanelItemCopy(FCTL_GETCURRENTPANELITEM, 0);

		if ( it != NULL && it->FileName != NULL && !(it->FileAttributes & FILE_ATTRIBUTE_DIRECTORY) )
		{
			wchar_t *pszPath = BuildFullPath(pszDir, it->FileName);

			if ( pszPath != NULL )
			{
				NlAdd(&nl, pszPath);
				MFree(pszPath);
			}
		}

		MFree(it);
	}

	// After a memory failure the list may lack some files (or the selection may have been
	// misread): it is not used as if it were complete
	if ( MemFailed() ) MsgBox(T(L"Not enough memory"), PLUGIN_TITLE, TRUE);
	else               ProcessNames(&nl);

	NlFree(&nl);
	MFree(pszDir);
}

// "mpver:*.dll": all the files matching a wildcard (the prefix "crver:" works too)
static void ProcessWildcard(const wchar_t *pszFull, const wchar_t *pszName)
{
	NAMELIST         nl;
	WIN32_FIND_DATAW fd;
	const size_t     dirLen = (size_t) (pszName - pszFull);

	MemFailReset();

	ZeroBytes(&nl, sizeof(nl));

	HANDLE h = FindFirstFileW(pszFull, &fd);

	if ( h != INVALID_HANDLE_VALUE )
	{
		do
		{
			if ( fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY ) continue;

			wchar_t *pszPath = (wchar_t *) MAlloc((dirLen + (size_t) lstrlenW(fd.cFileName) + 1) * sizeof(wchar_t));

			if ( pszPath != NULL )
			{
				for ( size_t i = 0; i < dirLen; i++ ) pszPath[i] = pszFull[i];

				lstrcpyW(pszPath + dirLen, fd.cFileName);

				NlAdd(&nl, pszPath);
				MFree(pszPath);
			}
		} while ( nl.n < 10000 && FindNextFileW(h, &fd) );

		FindClose(h);
	}

	// the directory, where the table is saved by default
	size_t n = dirLen;

	if ( n > 0 && pszFull[n - 1] == L'\\' ) n--;
	if ( n > ARRAYSIZE(g_szExportDir) - 1 ) n = ARRAYSIZE(g_szExportDir) - 1;

	for ( size_t i = 0; i < n; i++ ) g_szExportDir[i] = pszFull[i];

	g_szExportDir[n] = L'\0';

	if ( MemFailed() )
	{
		// the list may lack some files: it is not used as if it were complete
		MsgBox(T(L"Not enough memory"), PLUGIN_TITLE, TRUE);
	}
	else if ( nl.n == 0 )
	{
		MsgBox(T(L"No files found"), pszName, TRUE);
	}
	else
	{
		ProcessNames(&nl);
	}

	NlFree(&nl);
}

// "mpver:<file name>" or "crver:<file name>" : shows the version info of the given file
// (wildcards: a table); "mpver:" alone behaves like the plugins menu, i.e. uses the
// current panel item
static void ProcessCommandLine(const wchar_t *pszCmdLine)
{
	if ( pszCmdLine == NULL )
	{
		ProcessPanelItem();
		return;
	}

	MemFailReset();

	// Far gives us a read-only string, while Trim/Unquote modify it in place
	wchar_t *pszCmd = (wchar_t *) MAlloc(((size_t) lstrlenW(pszCmdLine) + 1) * sizeof(wchar_t));

	if ( pszCmd == NULL )
	{
		MsgBox(T(L"Not enough memory"), PLUGIN_TITLE, TRUE);

		return;
	}

	lstrcpyW(pszCmd, pszCmdLine);

	wchar_t *pszTrimmed = g_FSF.Trim(pszCmd);

	g_FSF.Unquote(pszTrimmed);

	if ( lstrlenW(pszTrimmed) == 0 )
	{
		ProcessPanelItem();
	}
	else
	{
		// relative names are resolved against the current directory of Far
		// (that is the directory of the active panel)
		DWORD cchFull = GetFullPathNameW(pszTrimmed, 0, NULL, NULL);

		if ( cchFull )
		{
			wchar_t *pszFull = (wchar_t *) MAlloc(((size_t) cchFull + 1) * sizeof(wchar_t));

			if ( pszFull == NULL )
			{
				MsgBox(T(L"Not enough memory"), PLUGIN_TITLE, TRUE);
			}
			else
			{
				if ( GetFullPathNameW(pszTrimmed, cchFull + 1, pszFull, NULL) )
				{
					const wchar_t *pszName = g_FSF.PointToName(pszFull);
					bool           bWild   = false;

					for ( const wchar_t *p = pszName; *p; p++ )
					{
						if ( *p == L'*' || *p == L'?' ) bWild = true;
					}

					if ( bWild ) ProcessWildcard(pszFull, pszName);
					else         ProcessFile(pszFull, pszName);
				}

				MFree(pszFull);
			}
		}
	}

	MFree(pszCmd);
}

// the file of the current viewer or editor
static void ProcessEditorViewerFile(bool bViewer)
{
	const size_t sz = bViewer ? (size_t) g_Info.ViewerControl(-1, VCTL_GETFILENAME, 0, NULL)
	                          : (size_t) g_Info.EditorControl(-1, ECTL_GETFILENAME, 0, NULL);

	if ( !sz ) return;

	MemFailReset();

	wchar_t *pszName = (wchar_t *) MAlloc((sz + 1) * sizeof(wchar_t));

	if ( pszName == NULL )
	{
		MsgBox(T(L"Not enough memory"), PLUGIN_TITLE, TRUE);

		return;
	}

	if ( bViewer ) g_Info.ViewerControl(-1, VCTL_GETFILENAME, (intptr_t) sz, pszName);
	else           g_Info.EditorControl(-1, ECTL_GETFILENAME, (intptr_t) sz, pszName);

	const DWORD cchFull = GetFullPathNameW(pszName, 0, NULL, NULL);

	if ( cchFull )
	{
		wchar_t *pszFull = (wchar_t *) MAlloc(((size_t) cchFull + 1) * sizeof(wchar_t));

		if ( pszFull == NULL )
		{
			MsgBox(T(L"Not enough memory"), PLUGIN_TITLE, TRUE);
		}
		else
		{
			if ( GetFullPathNameW(pszName, cchFull + 1, pszFull, NULL) )
			{
				ProcessFile(pszFull, g_FSF.PointToName(pszFull));
			}

			MFree(pszFull);
		}
	}

	MFree(pszName);
}

void WINAPI SetStartupInfoW(const PluginStartupInfo *Info)
{
	// Never read more than Far has actually given us
	size_t n = Info->StructSize < sizeof(g_Info) ? Info->StructSize : sizeof(g_Info);

	CopyBytes(&g_Info, Info, n);

	if ( Info->FSF != NULL )
	{
		n = Info->FSF->StructSize < sizeof(g_FSF) ? Info->FSF->StructSize : sizeof(g_FSF);

		CopyBytes(&g_FSF, Info->FSF, n);
	}

	g_Info.FSF = &g_FSF;

	LoadConfig();
}

void WINAPI GetGlobalInfoW(GlobalInfo *Info)
{
	Info->StructSize     = sizeof(GlobalInfo);
	Info->MinFarVersion  = MAKEFARVERSION(FARMANAGERVERSION_MAJOR, FARMANAGERVERSION_MINOR, FARMANAGERVERSION_REVISION, PLUGIN_MIN_FAR_BUILD, VS_RELEASE);
	Info->Version        = PLUGIN_VERSION;
	Info->Guid           = PLUGIN_GUID;
	Info->Title          = PLUGIN_NAME;
	Info->Description    = PLUGIN_DESC;
	Info->Author         = PLUGIN_AUTHOR;
}

void WINAPI GetPluginInfoW(PluginInfo *Info)
{
	static const wchar_t *PluginMenuStrings[1] = { PLUGIN_TITLE };

	Info->StructSize = sizeof(PluginInfo);
	Info->Flags      = PF_EDITOR | PF_VIEWER;

	Info->PluginMenu.Guids   = &PLUGIN_MENU_GUID;
	Info->PluginMenu.Strings = PluginMenuStrings;
	Info->PluginMenu.Count   = ARRAYSIZE(PluginMenuStrings);

	Info->PluginConfig.Guids   = &PLUGIN_CONFIG_GUID;
	Info->PluginConfig.Strings = PluginMenuStrings;
	Info->PluginConfig.Count   = ARRAYSIZE(PluginMenuStrings);

	Info->CommandPrefix = L"mpver:crver"; // "crver" is the prefix of CrFileVerInfo
}

HANDLE WINAPI OpenW(const OpenInfo *Info)
{
	if ( Info->OpenFrom == OPEN_COMMANDLINE )
	{
		// Data is a pointer to OpenCommandLineInfo, NOT a pointer to the string itself
		const OpenCommandLineInfo *pCmd = (const OpenCommandLineInfo *) Info->Data;

		ProcessCommandLine(pCmd != NULL ? pCmd->CommandLine : NULL);
	}
	else if ( Info->OpenFrom == OPEN_VIEWER )
	{
		ProcessEditorViewerFile(true);
	}
	else if ( Info->OpenFrom == OPEN_EDITOR )
	{
		ProcessEditorViewerFile(false);
	}
	else
	{
		ProcessPanelItem();
	}

	return nullptr;
}

// Plugins configuration (F9 > Options > Plugins configuration)
intptr_t WINAPI ConfigureW(const ConfigureInfo *Info)
{
	(void) Info;

	return ShowConfigDialog() ? TRUE : FALSE;
}

// Far asks whether the plugin can give the fields (the titles of the custom columns
// of the panel mode): yes, if it knows at least one of them
intptr_t WINAPI GetContentFieldsW(const GetContentFieldsInfo *Info)
{
	if ( Info == NULL || Info->Names == NULL )
	{
		return FALSE;
	}

	for ( size_t i = 0; i < Info->Count; i++ )
	{
		if ( ResolveField(Info->Names[i]) != F_NONE ) return TRUE;
	}

	return FALSE;
}

intptr_t WINAPI GetContentDataW(GetContentDataInfo *Info)
{
	if ( Info == NULL || Info->FilePath == NULL || Info->Names == NULL || Info->Values == NULL ||
		Info->Count == 0 || Info->Count > 64 )
	{
		return FALSE;
	}

	// what has to be read for the requested fields
	DWORD flags = 0;

	for ( size_t i = 0; i < Info->Count; i++ )
	{
		switch ( ResolveField(Info->Names[i]) )
		{
		case F_VERSION: case F_PRODVER: case F_DESC: case F_COMPANY: case F_PRODUCT: case F_ORIG:
			flags |= GR_VERSION;
			break;

		case F_MACHINE: case F_TYPE: case F_NET: case F_COMPILED:
			flags |= GR_PE;
			break;

		case F_SIG: case F_SIGNER:
			flags |= GR_PE | GR_SIG;
			break;
		}
	}

	if ( !flags )
	{
		return FALSE;
	}

	wchar_t        szShort[MAX_PATH];
	const wchar_t *pszPath = NtToWin32Path(Info->FilePath, szShort, ARRAYSIZE(szShort));

	CONTENTCTX *c = (CONTENTCTX *) MAlloc(sizeof(CONTENTCTX));

	if ( c == NULL )
	{
		return FALSE;
	}

	if ( !GatherRow(pszPath, &c->row, flags) || (c->row.attr & FILE_ATTRIBUTE_DIRECTORY) )
	{
		MFree(c->row.path);
		MFree(c);

		return FALSE;
	}

	for ( size_t i = 0; i < Info->Count; i++ )
	{
		const int      field = ResolveField(Info->Names[i]);
		const wchar_t *v     = field != F_NONE ? GetFieldValue(c, field) : NULL;

		Info->Values[i] = (v != NULL && v[0]) ? v : NULL;
	}

	c->key = Info->Values;

	AcquireSRWLockExclusive(&g_ContentLock);

	c->next    = g_pContent;
	g_pContent = c;

	ReleaseSRWLockExclusive(&g_ContentLock);

	return TRUE;
}

void WINAPI FreeContentDataW(const GetContentDataInfo *Info)
{
	if ( Info == NULL || Info->Values == NULL )
	{
		return;
	}

	CONTENTCTX *found = NULL;

	AcquireSRWLockExclusive(&g_ContentLock);

	for ( CONTENTCTX **pp = &g_pContent; *pp != NULL; pp = &(*pp)->next )
	{
		if ( (*pp)->key == Info->Values )
		{
			found = *pp;
			*pp   = found->next;
			break;
		}
	}

	ReleaseSRWLockExclusive(&g_ContentLock);

	if ( found != NULL )
	{
		MFree(found->row.path);
		MFree(found);
	}
}

#if defined(__GNUC__)
// Minimal entry point: the plugin does not need the C runtime initialization
extern "C" BOOL WINAPI DllMainCRTStartup(HANDLE hDll, DWORD dwReason, LPVOID lpReserved);

extern "C" BOOL WINAPI DllMainCRTStartup(HANDLE hDll, DWORD dwReason, LPVOID lpReserved)
{
	(void) lpReserved;
	(void) dwReason;
	(void) hDll;
	return TRUE;
}
#endif

#if defined(__GNUC__) && (defined(__i386__) || defined(__x86_64__))
// A compiler may call memset, memcpy and memmove even when the program does not (to clear
// or to copy a structure, for a loop...). They are here so that the plugin does not import
// them from the C runtime (msvcrt, ucrt): it has no dependency on any C runtime. The code
// is "rep movsb" / "rep stosb" (8086), so it cannot be turned into a call to itself.
extern "C" void *memset(void *pDst, int c, size_t n)
{
	void *pRet = pDst;

	__asm__ __volatile__("rep stosb" : "+D" (pDst), "+c" (n) : "a" (c) : "memory");

	return pRet;
}

extern "C" void *memcpy(void *pDst, const void *pSrc, size_t n)
{
	void *pRet = pDst;

	__asm__ __volatile__("rep movsb" : "+D" (pDst), "+S" (pSrc), "+c" (n) : : "memory");

	return pRet;
}

extern "C" void *memmove(void *pDst, const void *pSrc, size_t n)
{
	void *pRet = pDst;

	// The test is done on the addresses taken as numbers: "pSrc + n" is not built, because
	// it could go beyond the end of the address space and wrap around.
	const uintptr_t d = (uintptr_t) pDst;
	const uintptr_t s = (uintptr_t) pSrc;

	if (d <= s || d - s >= n)
	{
		__asm__ __volatile__("rep movsb" : "+D" (pDst), "+S" (pSrc), "+c" (n) : : "memory");
	}
	else
	{
		// overlapping, with the destination above the source: from the end
		pDst = (BYTE *) pDst + n - 1;
		pSrc = (const BYTE *) pSrc + n - 1;

		__asm__ __volatile__("std\n\trep movsb\n\tcld" : "+D" (pDst), "+S" (pSrc), "+c" (n) : : "memory", "cc");
	}

	return pRet;
}
#endif
