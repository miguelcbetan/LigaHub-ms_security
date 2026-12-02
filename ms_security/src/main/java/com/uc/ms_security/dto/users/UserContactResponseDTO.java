package com.uc.ms_security.dto.users;

import lombok.Value;

/** Datos mínimos de contacto de una cuenta activa (HU-GH-01). */
@Value
public class UserContactResponseDTO {
    Long id;
    String name;
    String email;
}
