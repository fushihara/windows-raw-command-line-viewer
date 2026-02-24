// DumpCmdline.cpp : このファイルには 'main' 関数が含まれています。プログラム実行の開始と終了がそこで行われます。
//

#include "pch.h"
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <stdio.h>

struct PrivInfo {
	bool isProcessElevated;      // UAC昇格済みか（管理者として実行相当）
	bool isUserInAdminsGroup;    // Administrators グループ所属か（昇格してない場合でもYESになり得る）
	DWORD integrityRid;          // 例: SECURITY_MANDATORY_MEDIUM_RID など
	const wchar_t* integrityName; // "Low"/"Medium"/"High"/"System"/"Protected" など
};

static const wchar_t* IntegrityNameFromRid(DWORD rid) {
	if (rid >= SECURITY_MANDATORY_PROTECTED_PROCESS_RID) return L"Protected";
	if (rid >= SECURITY_MANDATORY_SYSTEM_RID) return L"System";
	if (rid >= SECURITY_MANDATORY_HIGH_RID) return L"High";
	if (rid >= SECURITY_MANDATORY_MEDIUM_RID) return L"Medium";
	if (rid >= SECURITY_MANDATORY_LOW_RID) return L"Low";
	return L"Untrusted";
}

static bool GetPrivilegeInfo(PrivInfo* out) {
	if (!out) return false;
	*out = PrivInfo{};

	// ---- 1) Open current process token ----
	HANDLE token = NULL;
	if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
		return false;
	}

	// ---- 2) IsProcessElevated (TokenElevation) ----
	TOKEN_ELEVATION elevation{};
	DWORD retLen = 0;
	if (GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &retLen)) {
		out->isProcessElevated = (elevation.TokenIsElevated != 0);
	}
	else {
		out->isProcessElevated = false;
	}

	// ---- 3) IsUserInAdministratorsGroup (CheckTokenMembership) ----
	SID_IDENTIFIER_AUTHORITY NtAuthority = SECURITY_NT_AUTHORITY;
	PSID adminSid = NULL;
	BOOL isMember = FALSE;

	if (AllocateAndInitializeSid(
		&NtAuthority, 2,
		SECURITY_BUILTIN_DOMAIN_RID,
		DOMAIN_ALIAS_RID_ADMINS,
		0, 0, 0, 0, 0, 0,
		&adminSid)) {

		// NOTE: token を渡す方が意図が明確（NULLでも可）
		if (!CheckTokenMembership(token, adminSid, &isMember)) {
			isMember = FALSE;
		}
		FreeSid(adminSid);
	}
	out->isUserInAdminsGroup = (isMember != FALSE);

	// ---- 4) Integrity Level (TokenIntegrityLevel) ----
	// TokenIntegrityLevel は可変長。まずサイズ取得。
	retLen = 0;
	GetTokenInformation(token, TokenIntegrityLevel, NULL, 0, &retLen);
	if (retLen != 0) {
		PTOKEN_MANDATORY_LABEL til = (PTOKEN_MANDATORY_LABEL)LocalAlloc(LPTR, retLen);
		if (til) {
			if (GetTokenInformation(token, TokenIntegrityLevel, til, retLen, &retLen)) {
				// SID の最後のサブオーソリティが Integrity RID
				DWORD ilCount = *GetSidSubAuthorityCount(til->Label.Sid);
				DWORD rid = *GetSidSubAuthority(til->Label.Sid, ilCount - 1);

				out->integrityRid = rid;
				out->integrityName = IntegrityNameFromRid(rid);
			}
			LocalFree(til);
		}
	}

	CloseHandle(token);
	return true;
}

int main()
{
	{
		printf("GetCommandLineA:\n");
		LPCSTR text = GetCommandLineA();
		size_t len = strlen(text);
		printf("Length: %zu byte\n", len);
		printf("text:[%s]\n", text);
		for (int y = 0;; y += 16) {
			int x;
			for (x = 0; x < 16 && text[y + x] != 0; ++x) {
				printf("%02X ", text[y + x] & 255);
			}
			bool eof = x != 16;
			for (; x < 16; ++x) {
				printf("   ");
			}
			for (x = 0; x < 16 && text[y + x] != 0; ++x) {
				printf("%c", isprint(text[y + x]) ? text[y + x] : '.');
			}
			printf("\n");
			if (eof) {
				break;
			}
		}
	}
	{
		printf("\n\nGetCommandLineW:\n");
		LPCWSTR text = GetCommandLineW();
		size_t chars = wcslen(text);                 // 文字数（wchar_t 数）
		size_t bytes = chars * sizeof(wchar_t);      // バイト数（NUL除外）
		printf("Length: %zu byte\n", bytes);
		wprintf(L"text:[%s]\n", text);
		for (int y = 0;; y += 16) {
			int x;
			for (x = 0; x < 16 && text[y + x] != 0; ++x) {
				printf("%04X ", text[y + x] & 65535);
			}
			bool eof = x != 16;
			for (; x < 16; ++x) {
				printf("     ");
			}
			for (x = 0; x < 16 && text[y + x] != 0; ++x) {
				printf("%C", isprint(text[y + x]) ? text[y + x] : L'.');
			}
			printf("\n");
			if (eof) {
				break;
			}
		}
		{
			printf("\n\nGetEnvironmentStringsW:\n");
			LPWCH env = GetEnvironmentStringsW();
			for (LPWCH p = env; *p; ) {
				wprintf(L"[%ls]\n", p);
				p += wcslen(p) + 1;
			}
			FreeEnvironmentStringsW(env);
		}
		{
			printf("\n\nGetCurrentDirectoryW:\n");
			DWORD len = GetCurrentDirectoryW(0, NULL);
			if (len == 0) return 1;
			wchar_t* buf = (wchar_t*)malloc(sizeof(wchar_t) * len);
			if (!buf) return 1;
			GetCurrentDirectoryW(len, buf);
			printf("Length: %lu byte\n", len);
			wprintf(L"[%ls]\n", buf);
			free(buf);
		}
		{
			printf("\n\nGetPrivilegeInfo:\n");
			PrivInfo info{};
			if (!GetPrivilegeInfo(&info)) {
				wprintf(L"GetPrivilegeInfo failed. err=%lu\n", GetLastError());
				return 1;
			}
			wprintf(L"elevated(admin): %ls\n", info.isProcessElevated ? L"YES" : L"NO");
			wprintf(L"in Administrators group: %ls\n", info.isUserInAdminsGroup ? L"YES" : L"NO");
			wprintf(L"integrity: %ls (RID=%lu)\n", info.integrityName ? info.integrityName : L"(unknown)", info.integrityRid);

		}
	}
	return 0;
}
// プログラムの実行: Ctrl + F5 または [デバッグ] > [デバッグなしで開始] メニュー
// プログラムのデバッグ: F5 または [デバッグ] > [デバッグの開始] メニュー

// 作業を開始するためのヒント: 
//    1. ソリューション エクスプローラー ウィンドウを使用してファイルを追加/管理します 
//   2. チーム エクスプローラー ウィンドウを使用してソース管理に接続します
//   3. 出力ウィンドウを使用して、ビルド出力とその他のメッセージを表示します
//   4. エラー一覧ウィンドウを使用してエラーを表示します
//   5. [プロジェクト] > [新しい項目の追加] と移動して新しいコード ファイルを作成するか、[プロジェクト] > [既存の項目の追加] と移動して既存のコード ファイルをプロジェクトに追加します
//   6. 後ほどこのプロジェクトを再び開く場合、[ファイル] > [開く] > [プロジェクト] と移動して .sln ファイルを選択します
