package com.trustvault.audit;

import java.security.Principal;

import org.springframework.data.domain.Page;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;

import com.trustvault.entity.User;
import com.trustvault.entity.UserRole;
import com.trustvault.repository.UserRepository;

/**
 * Read-only view of the audit trail. There is intentionally no endpoint that edits or
 * deletes a row. Who sees what is decided in {@link AuditService#visibleTo}, on the server,
 * from the logged-in user only; nothing the client sends can widen it.
 */
@Controller
public class AuditController {

    private final AuditService audit;
    private final UserRepository users;

    public AuditController(AuditService audit, UserRepository users) {
        this.audit = audit;
        this.users = users;
    }

    @GetMapping("/audit")
    public String auditLog(Principal principal,
            @RequestParam(required = false) Long documentId,
            @RequestParam(defaultValue = "0") int page,
            Model model) {
        User viewer = currentUser(principal);
        Page<AuditEntry> entries = audit.visibleTo(viewer, documentId, page, 50);
        boolean admin = viewer.getRole() == UserRole.ADMIN;
        model.addAttribute("entries", entries);
        model.addAttribute("documentId", documentId);
        model.addAttribute("admin", admin);
        if (admin) {
            model.addAttribute("verification", audit.verifyChain());
        }
        return "audit";
    }

    private User currentUser(Principal principal) {
        if (principal == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
        }
        // Spring Security's principal name is the user's email.
        return users.findByEmail(principal.getName())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED));
    }
}
