package com.trustvault.security;

import java.util.Collection;
import java.util.List;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import com.trustvault.entity.User;

/**
 * The logged-in principal stored in the server-side session.
 *
 * Controllers get it with {@code @AuthenticationPrincipal TrustVaultUserDetails me} and must use
 * {@link #getUserId()} for every ownership / sharing check. Never trust a user id sent by the client.
 */
public class TrustVaultUserDetails implements UserDetails {

    private final Long userId;
    private final String email;
    private final String name;
    private final String passwordHash;
    private final List<GrantedAuthority> authorities;

    public TrustVaultUserDetails(User user) {
        this.userId = user.getId();
        this.email = user.getEmail();
        this.name = user.getName();
        this.passwordHash = user.getPasswordHash();
        this.authorities = List.of(new SimpleGrantedAuthority("ROLE_" + user.getRole().name()));
    }

    public Long getUserId() {
        return userId;
    }

    public String getName() {
        return name;
    }

    public boolean isAdmin() {
        return authorities.stream().anyMatch(a -> "ROLE_ADMIN".equals(a.getAuthority()));
    }

    @Override
    public String getUsername() {
        return email;
    }

    @Override
    public String getPassword() {
        return passwordHash;
    }

    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        return authorities;
    }
}
