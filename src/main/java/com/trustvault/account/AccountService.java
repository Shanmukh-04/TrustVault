package com.trustvault.account;

import java.nio.charset.StandardCharsets;

import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.trustvault.entity.User;
import com.trustvault.repository.UserRepository;

@Service
public class AccountService {

    /** BCrypt only looks at the first 72 bytes; longer passwords are rejected, not silently cut. */
    static final int BCRYPT_MAX_BYTES = 72;

    private final UserRepository users;
    private final PasswordEncoder passwordEncoder;

    public AccountService(UserRepository users, PasswordEncoder passwordEncoder) {
        this.users = users;
        this.passwordEncoder = passwordEncoder;
    }

    public static boolean passwordTooLong(String password) {
        return password != null && password.getBytes(StandardCharsets.UTF_8).length > BCRYPT_MAX_BYTES;
    }

    /** Creates a USER account. The plain password is hashed with BCrypt and never stored. */
    @Transactional
    public User register(SignupForm form) {
        String email = EmailNormalizer.normalize(form.getEmail());
        if (users.existsByEmail(email)) {
            throw new EmailAlreadyRegisteredException();
        }
        if (passwordTooLong(form.getPassword())) {
            throw new IllegalArgumentException("Password is too long");
        }
        User user = new User(form.getName().trim(), email, passwordEncoder.encode(form.getPassword()));
        try {
            return users.saveAndFlush(user);
        } catch (DataIntegrityViolationException e) {
            // Two signups with the same email at once: the unique index on users.email wins.
            throw new EmailAlreadyRegisteredException();
        }
    }
}
