package com.srijan.authkit.auth;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

public record Credentials(
        @NotBlank @Email @Size(max = 254) String email,
        @NotBlank @Size(min = 12, max = 72) String password) {

    public Credentials {
        if (email != null) {
            email = email.strip().toLowerCase(Locale.ROOT);
        }
    }

    @AssertTrue
    public boolean isPasswordValidForBcrypt() {
        return password == null || (password.indexOf('\0') == -1
                && StandardCharsets.UTF_8.newEncoder().canEncode(password)
                && password.codePointCount(0, password.length()) >= 12
                && password.getBytes(StandardCharsets.UTF_8).length <= 72);
    }

    @Override public String toString() { return "Credentials[redacted]"; }
}
