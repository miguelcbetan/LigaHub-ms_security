package com.uc.ms_security.controller;

import com.uc.ms_security.dto.users.UserContactResponseDTO;
import com.uc.ms_security.dto.users.UserLookupRequestDTO;
import com.uc.ms_security.dto.users.UserStatusRequestDTO;
import com.uc.ms_security.dto.users.UserStatusResponseDTO;
import com.uc.ms_security.service.UserService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * HU-GH-01: ms_business resuelve el correo del destinatario de un chat y
 * consulta si las cuentas de una conversación siguen activas (CA-18).
 * Se usa POST para que los datos no viajen en la URL ni queden en los logs.
 * La autorización es la dinámica (permisos POST /api/internal/users/lookup y
 * POST /api/internal/users/status).
 */
@RestController
@RequestMapping("/api/internal/users")
@RequiredArgsConstructor
public class InternalUserController {

    private final UserService userService;

    @PostMapping("/lookup")
    public UserContactResponseDTO lookup(@Valid @RequestBody UserLookupRequestDTO request) {
        return userService.findActiveContactByEmail(request.getEmail());
    }

    /** Una entrada por id pedido; un id inexistente se informa como inactivo. */
    @PostMapping("/status")
    public List<UserStatusResponseDTO> status(@Valid @RequestBody UserStatusRequestDTO request) {
        return userService.findAccountStatuses(request.getIds());
    }
}
