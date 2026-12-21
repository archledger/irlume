// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

#include <security/pam_modules.h>
#include <stddef.h>
#include <string.h>

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags,
                                  int argc, const char **argv) {
    (void)flags;
    static int attempt;
    ++attempt;
    const char *token = attempt == 1 ? "synthetic-old-password" : NULL;
    const int locality = argc == 1 && strcmp(argv[0], "locality") == 0;
    if (locality) {
        const char *host = attempt == 2 ? "192.0.2.7" : "localhost";
        if (pam_set_item(pamh, PAM_RHOST, host) != PAM_SUCCESS)
            return PAM_SYSTEM_ERR;
        if (attempt == 2)
            token = "synthetic-remote-password";
        else if (attempt == 3)
            token = "synthetic-new-password";
    }
    if (pam_set_item(pamh, PAM_AUTHTOK, token) != PAM_SUCCESS)
        return PAM_SYSTEM_ERR;
    return attempt == 1 && !locality ? PAM_IGNORE : PAM_SUCCESS;
}
