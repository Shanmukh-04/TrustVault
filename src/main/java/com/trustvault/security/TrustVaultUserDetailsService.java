package com.trustvault.security;

import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

import com.trustvault.account.EmailNormalizer;
import com.trustvault.repository.UserRepository;

/** Loads users by email for Spring Security's login check. */
@Service
public class TrustVaultUserDetailsService implements UserDetailsService {

    private final UserRepository users;

    public TrustVaultUserDetailsService(UserRepository users) {
        this.users = users;
    }

    @Override
    public UserDetails loadUserByUsername(String email) {
        // Same message for every failure: the login page never says whether the email exists.
        return users.findByEmail(EmailNormalizer.normalize(email))
            .map(TrustVaultUserDetails::new)
            .orElseThrow(() -> new UsernameNotFoundException("Bad credentials"));
    }
}
