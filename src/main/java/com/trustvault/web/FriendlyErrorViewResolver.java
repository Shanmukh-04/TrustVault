package com.trustvault.web;

import java.util.Map;

import org.springframework.boot.webmvc.autoconfigure.error.ErrorViewResolver;
import org.springframework.http.HttpStatus;
import org.springframework.security.web.WebAttributes;
import org.springframework.security.web.csrf.CsrfException;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.ModelAndView;

import jakarta.servlet.http.HttpServletRequest;

/**
 * Renders every error that reaches /error (404s, security 403s, 500s) with the app's own
 * error page instead of Spring Boot's Whitelabel page. Messages are fixed text chosen by
 * status, so no exception detail or stack trace ever reaches the browser.
 */
@Component
public class FriendlyErrorViewResolver implements ErrorViewResolver {

    @Override
    public ModelAndView resolveErrorView(HttpServletRequest request, HttpStatus status, Map<String, Object> model) {
        String title;
        String message;
        boolean expired = request.getAttribute(WebAttributes.ACCESS_DENIED_403) instanceof CsrfException;
        if (expired) {
            title = "Session expired";
            message = "This form was opened in a session that has ended (for example after the server "
                    + "restarted or you were idle for 30 minutes). Nothing was changed. Sign in again and retry.";
        } else if (status == HttpStatus.FORBIDDEN) {
            title = "Not allowed";
            message = "You do not have permission to do that.";
        } else if (status == HttpStatus.NOT_FOUND) {
            title = "Page not found";
            message = "There is nothing at this address.";
        } else if (status.is4xxClientError()) {
            title = "Request not accepted";
            message = "The request could not be processed. Go back and try again.";
        } else {
            title = "Something went wrong";
            message = "An unexpected error happened on our side. Try again in a moment.";
        }
        ModelAndView mav = new ModelAndView("error");
        mav.setStatus(status);
        mav.addObject("status", status.value());
        mav.addObject("title", title);
        mav.addObject("message", message);
        mav.addObject("expired", expired);
        return mav;
    }
}
