#pragma once

#include <windows.h>

#include <cstring>

namespace device_agent::terminal_files::detail {

// On some Windows builds ReplaceFileW promotes inherited grants to explicit
// grants and then inherits the same list again. Only this exact shape can be
// restored. Explicit grants must not survive later changes to the parent ACL.
inline bool DuplicatedInheritedGrants(PACL before, PACL after) {
    if (!before || !after || !IsValidAcl(before) || !IsValidAcl(after) ||
        before->AclRevision != after->AclRevision || !before->AceCount ||
        after->AceCount != 2 * before->AceCount) return false;
    for (DWORD i = 0; i < before->AceCount; ++i) {
        void *original = nullptr, *promoted = nullptr, *inherited = nullptr;
        if (!GetAce(before, i, &original) || !GetAce(after, i, &promoted) ||
            !GetAce(after, i + before->AceCount, &inherited)) return false;
        const auto& ace = *static_cast<const ACE_HEADER*>(original);
        const auto& copy = *static_cast<const ACE_HEADER*>(promoted);
        if (ace.AceType != ACCESS_ALLOWED_ACE_TYPE || ace.AceFlags != INHERITED_ACE ||
            ace.AceSize < sizeof(ACCESS_ALLOWED_ACE) ||
            copy.AceType != ace.AceType || copy.AceFlags != 0 || copy.AceSize != ace.AceSize ||
            static_cast<const ACE_HEADER*>(inherited)->AceSize != ace.AceSize ||
            std::memcmp(original, inherited, ace.AceSize) != 0 ||
            std::memcmp(static_cast<const BYTE*>(original) + sizeof(ACE_HEADER),
                        static_cast<const BYTE*>(promoted) + sizeof(ACE_HEADER),
                        ace.AceSize - sizeof(ACE_HEADER)) != 0) return false;
    }
    return true;
}

}  // namespace device_agent::terminal_files::detail
