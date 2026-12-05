package com.trustvault.web;

import java.nio.charset.StandardCharsets;
import java.util.List;

import org.springframework.http.CacheControl;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import com.trustvault.entity.Document;
import com.trustvault.entity.DocumentAction;
import com.trustvault.entity.Share;
import com.trustvault.entity.SharePermission;
import com.trustvault.service.DocumentAccessService;
import com.trustvault.service.DocumentService;
import com.trustvault.service.FileNames;
import com.trustvault.service.InvalidShareException;
import com.trustvault.service.InvalidUploadException;
import com.trustvault.service.SharingService;
import com.trustvault.security.TrustVaultUserDetails;
import com.trustvault.service.StoredFile;

/**
 * Document pages and file responses. This class makes no access decisions of
 * its own: every handler passes the signed-in user's id to a service, and the
 * service asks DocumentAccessService. Buttons hidden in the pages are only for
 * convenience; the services refuse the request either way.
 */
@Controller
@RequestMapping("/documents")
public class DocumentController {

    private final DocumentService documentService;
    private final SharingService sharingService;
    private final DocumentAccessService access;

    public DocumentController(DocumentService documentService, SharingService sharingService,
            DocumentAccessService access) {
        this.documentService = documentService;
        this.sharingService = sharingService;
        this.access = access;
    }

    @GetMapping
    public String list(@AuthenticationPrincipal TrustVaultUserDetails principal, Model model) {
        Long me = principal.getUserId();
        model.addAttribute("owned", documentService.listOwned(me));
        model.addAttribute("shared", documentService.listSharedWith(me));
        return "documents/list";
    }

    @PostMapping
    public String upload(@RequestParam("file") MultipartFile file, @AuthenticationPrincipal TrustVaultUserDetails principal,
            RedirectAttributes redirect) {
        Long me = principal.getUserId();
        try {
            Document document = documentService.upload(me, file);
            redirect.addFlashAttribute("message", "Uploaded " + document.getFileName() + ".");
            return "redirect:/documents/" + document.getId();
        } catch (InvalidUploadException e) {
            redirect.addFlashAttribute("error", e.getMessage());
            return "redirect:/documents";
        }
    }

    @GetMapping("/{id}")
    public String detail(@PathVariable Long id, @AuthenticationPrincipal TrustVaultUserDetails principal, Model model) {
        Long me = principal.getUserId();
        Document document = documentService.getForDetails(id, me);
        boolean canManage = access.can(id, me, DocumentAction.SHARE);
        List<Share> shares = canManage ? sharingService.listShares(id, me) : List.of();

        model.addAttribute("document", document);
        model.addAttribute("isOwner", document.isOwnedBy(me));
        model.addAttribute("canManage", canManage);
        model.addAttribute("canDownload", access.can(id, me, DocumentAction.DOWNLOAD));
        model.addAttribute("canPreview", FileNames.isInlineSafe(document.getContentType()));
        model.addAttribute("shares", shares);
        model.addAttribute("permissions", SharePermission.values());
        return "documents/detail";
    }

    @GetMapping("/{id}/view")
    public ResponseEntity<byte[]> view(@PathVariable Long id, @AuthenticationPrincipal TrustVaultUserDetails principal) {
        StoredFile file = documentService.openForView(id, principal.getUserId());
        return fileResponse(file, ContentDisposition.inline());
    }

    @GetMapping("/{id}/download")
    public ResponseEntity<byte[]> download(@PathVariable Long id, @AuthenticationPrincipal TrustVaultUserDetails principal) {
        StoredFile file = documentService.openForDownload(id, principal.getUserId());
        return fileResponse(file, ContentDisposition.attachment());
    }

    @PostMapping("/{id}/shares")
    public String share(@PathVariable Long id, @RequestParam("email") String email,
            @RequestParam("permission") SharePermission permission, @AuthenticationPrincipal TrustVaultUserDetails principal,
            RedirectAttributes redirect) {
        Long me = principal.getUserId();
        try {
            Share share = sharingService.share(id, me, email, permission);
            redirect.addFlashAttribute("message", "Shared with " + share.getGrantee().getEmail()
                    + " (" + permission.name().toLowerCase() + ").");
        } catch (InvalidShareException e) {
            redirect.addFlashAttribute("error", e.getMessage());
        }
        return "redirect:/documents/" + id;
    }

    @PostMapping("/{id}/shares/{granteeId}/revoke")
    public String revoke(@PathVariable Long id, @PathVariable Long granteeId, @AuthenticationPrincipal TrustVaultUserDetails principal,
            RedirectAttributes redirect) {
        Long me = principal.getUserId();
        try {
            sharingService.revoke(id, me, granteeId);
            redirect.addFlashAttribute("message", "Access revoked.");
        } catch (InvalidShareException e) {
            redirect.addFlashAttribute("error", e.getMessage());
        }
        return "redirect:/documents/" + id;
    }

    @PostMapping("/{id}/delete")
    public String delete(@PathVariable Long id, @AuthenticationPrincipal TrustVaultUserDetails principal, RedirectAttributes redirect) {
        documentService.delete(id, principal.getUserId());
        redirect.addFlashAttribute("message", "Document deleted.");
        return "redirect:/documents";
    }

    /**
     * File bytes go out with no-store so neither the browser nor a proxy keeps
     * a copy that would outlive a revoke, nosniff so the browser trusts our
     * content type, and a CSP that stops any active content from running.
     */
    private static ResponseEntity<byte[]> fileResponse(StoredFile file, ContentDisposition.Builder disposition) {
        Document document = file.document();
        MediaType type = MediaType.parseMediaType(document.getContentType());
        if (type.equals(MediaType.TEXT_PLAIN)) {
            type = new MediaType(MediaType.TEXT_PLAIN, StandardCharsets.UTF_8);
        }
        boolean pdf = MediaType.APPLICATION_PDF.equalsTypeAndSubtype(type);
        String csp = pdf
                ? "default-src 'none'; object-src 'self'; style-src 'unsafe-inline'"
                : "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; sandbox";
        return ResponseEntity.ok()
                .contentType(type)
                .contentLength(file.data().length)
                .cacheControl(CacheControl.noStore())
                .header(HttpHeaders.PRAGMA, "no-cache")
                .header("X-Content-Type-Options", "nosniff")
                .header("Content-Security-Policy", csp)
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        disposition.filename(document.getFileName(), StandardCharsets.UTF_8).build().toString())
                .body(file.data());
    }
}
