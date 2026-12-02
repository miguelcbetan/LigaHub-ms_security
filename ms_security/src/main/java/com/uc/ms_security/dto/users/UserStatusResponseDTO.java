package com.uc.ms_security.dto.users;

import lombok.Value;

/** Solo id y estado: no expone nombre ni correo (HU-GH-01, CA-18). */
@Value
public class UserStatusResponseDTO {
    Long id;
    boolean active;
}
