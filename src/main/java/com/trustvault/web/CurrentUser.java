package com.trustvault.web;

import java.security.Principal;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

import com.trustvault.entity.User;
import com.trustvault.repository.UserRepository;

/**
 * Turns the authenticated principal into our user id. The id always comes from
 * the server-side session, never from a request parameter, so a caller cannot
 * act as someone else by changing a field.
 *
 * The principal's name is the user's email (the login username).
 */
@Component
public class CurrentUser {

    private final UserRepository users;

    public CurrentUser(UserRepository users) {
        this.users = users;
    }

    public Long requireId(Principal principal) {
        if (principal == null || principal.getName() == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
        }
        return users.findByEmail(principal.getName())
                .map(User::getId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED));
    }
}
