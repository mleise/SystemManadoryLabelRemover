#include <aclapi.h>
#include <tchar.h>

void printError(const _TCHAR* msg, DWORD error)
{
    LPTSTR buffer;
    if (FormatMessage(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, error, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT), (LPTSTR)&buffer, 0, NULL))
    {
        _tprintf(_T("%s with 0x%08x: %s"), msg, error, buffer);
        LocalFree(buffer);
    }
    else
    {
        _tprintf(_T("%s with 0x%08x\n"), msg, GetLastError());
    }
}

int _tmain(int argc, _TCHAR* argv[])
{
    int result = 1;
    DWORD error;

    if (argc == 3 && _tcscmp(argv[1], _T("--test")) == 0)
    {
        PACL sacl;
        PSECURITY_DESCRIPTOR sd;
        if ((error = GetNamedSecurityInfo(argv[2], SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION, NULL, NULL, NULL, &sacl, &sd)) == 0)
        {
            if (sacl)
            {
                if (sacl->AceCount == 1)
                {
                    PSYSTEM_MANDATORY_LABEL_ACE ace;
                    if (GetAce(sacl, 0, (LPVOID*)&ace))
                    {
                        if (ace->Header.AceType == SYSTEM_MANDATORY_LABEL_ACE_TYPE)
                        {
                            SID* sid = (SID*)&ace->SidStart;
                            if (IsValidSid(sid))
                            {
                                if (*GetSidSubAuthorityCount(sid) == 1)
                                {
                                    static const BYTE mandatoryLabelAuthority[6] = SECURITY_MANDATORY_LABEL_AUTHORITY;
                                    if (!memcmp(GetSidIdentifierAuthority(sid)->Value, mandatoryLabelAuthority, 6))
                                    {
                                        DWORD subAuthority = *GetSidSubAuthority(sid, 0);
                                        _tprintf(_T("Mandatory level is "));
                                        switch (subAuthority)
                                        {
                                            case 0x1000:
                                            _tprintf(_T("\"low integrity\""));
                                            break;
                                            case 0x2000:
                                            _tprintf(_T("\"medium integrity\""));
                                            break;
                                            case 0x3000:
                                            _tprintf(_T("\"high integrity\""));
                                            break;
                                            default:
                                            _tprintf(_T("0x%04x, which is none of the known values! Aborting.\n"), subAuthority);
                                            goto UnknownLevel;
                                        }
                                        if (ace->Mask)
                                        {
                                            bool hadOne = false;
                                            _tprintf(_T(" and prevents: "));
                                            if (ace->Mask & SYSTEM_MANDATORY_LABEL_NO_READ_UP)
                                            {
                                                _tprintf(_T("reading"));
                                                hadOne = true;
                                            }
                                            if (ace->Mask & SYSTEM_MANDATORY_LABEL_NO_WRITE_UP)
                                            {
                                                if (hadOne) _tprintf(_T(", "));
                                                _tprintf(_T("writing"));
                                                hadOne = true;
                                            }
                                            if (ace->Mask & SYSTEM_MANDATORY_LABEL_NO_EXECUTE_UP)
                                            {
                                                if (hadOne) _tprintf(_T(", "));
                                                _tprintf(_T("execution of programs"));
                                            }
                                        }
                                        _tprintf(_T("\n"));
                                        result = 0;
                                    UnknownLevel:;
                                    }
                                    else
                                    {
                                        _tprintf(_T("Mandatory label's SID top-level authority is not SECURITY_MANDATORY_LABEL_AUTHORITY! Aborting.\n"));
                                    }
                                }
                                else
                                {
                                    _tprintf(_T("Expected exactly one sub-authority on the security identifier, but got %u! Aborting.\n"), sid->SubAuthorityCount);
                                }
                            }
                            else
                            {
                                _tprintf(_T("SID is deemed broken by Windows! Aborting.\n"));
                            }
                        }
                        else
                        {
                            _tprintf(_T("Despite requesting only the mandatory label ACE, Windows gave us an ACE of type %u instead. Aborting.\n"), ace->Header.AceType);
                        }
                    }
                    else
                    {
                        printError(_T("GetAce() failed"), GetLastError());
                    }
                }
                else
                {
                    _tprintf(_T("Despite requesting only the mandatory label ACE, Windows returned %u ACE entries. Aborting.\n"), sacl->AceCount);
                }
            }
            else
            {
                _tprintf(_T("Could not see the mandatory label on this file. It's either absent of you lack the administrator privileges to see it.\n"));
            }
            LocalFree(sd);
        }
        else
        {
            printError(_T("GetNamedSecurityInfo() failed"), error);
        }
    }
    else if (argc == 3 && _tcscmp(argv[1], _T("--clear")) == 0)
    {
        _tprintf(_T("Erasing mandatory label now... "));
        ACL emptyAcl;
        static_assert(sizeof(ACL) % sizeof(DWORD) == 0, "ACL size must be a multiple of DWORD");
        InitializeAcl(&emptyAcl, sizeof(ACL), ACL_REVISION);
        if ((error = SetNamedSecurityInfo(argv[2], SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION, NULL, NULL, NULL, &emptyAcl)) == 0)
        {
            _tprintf(_T("Success!\n"));
            result = 0;
        }
        else
        {
            _tprintf(_T("Failure!\n"));
            printError(_T("SetNamedSecurityInfo() failed"), error);
        }
    }
    else
    {
        _tprintf(_T(
            "NTFS system mandatory label remover\n"
            "Usage: SystemMandatoryLabelRemover {--help | --test <file> | --clear <file>}.\n"
            "\n"
            "  --help: Shows this help screen.\n"
            "  --test <file>: Try to access and print out the system mandatory label of <file>.\n"
            "  --clear <file>: Removes an existing system mandatory label from <file>.\n"
            "\n"
            "Repository: <https://github.com/mleise/SystemMandatoryLabelRemover>\n"
        ));
    }
    return result;
}
