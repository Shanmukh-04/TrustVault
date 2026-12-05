package com.trustvault.account;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;

import com.trustvault.security.TrustVaultUserDetails;

import jakarta.validation.Valid;

@Controller
public class AuthController {

    private final AccountService accountService;

    public AuthController(AccountService accountService) {
        this.accountService = accountService;
    }

    /** Spring Security handles POST /login itself; this only renders the form. */
    @GetMapping("/login")
    public String login(@AuthenticationPrincipal TrustVaultUserDetails me) {
        return me != null ? "redirect:/" : "login";
    }

    @GetMapping("/signup")
    public String signupForm(@AuthenticationPrincipal TrustVaultUserDetails me, Model model) {
        if (me != null) {
            return "redirect:/";
        }
        model.addAttribute("form", new SignupForm());
        return "signup";
    }

    @PostMapping("/signup")
    public String signup(@Valid @ModelAttribute("form") SignupForm form, BindingResult errors) {
        if (form.getPassword() != null && !form.getPassword().equals(form.getConfirmPassword())) {
            errors.rejectValue("confirmPassword", "mismatch", "Passwords do not match");
        }
        if (AccountService.passwordTooLong(form.getPassword())) {
            errors.rejectValue("password", "tooLong", "Password must be at most 72 bytes");
        }
        if (errors.hasErrors()) {
            return "signup";
        }
        try {
            accountService.register(form);
        } catch (EmailAlreadyRegisteredException e) {
            errors.rejectValue("email", "taken", e.getMessage());
            return "signup";
        }
        return "redirect:/login?registered";
    }

    @GetMapping("/")
    public String home(@AuthenticationPrincipal TrustVaultUserDetails me, Model model) {
        model.addAttribute("me", me);
        return "home";
    }
}
