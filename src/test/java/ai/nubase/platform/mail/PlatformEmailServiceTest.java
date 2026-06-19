package ai.nubase.platform.mail;

import ai.nubase.platform.mail.PlatformEmailService.PlatformEmailDeliveryException;
import ai.nubase.platform.mail.PlatformEmailService.Purpose;
import jakarta.mail.Session;
import jakarta.mail.internet.MimeMessage;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mail.MailSendException;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Properties;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class PlatformEmailServiceTest {

    private JavaMailSender mailSender;
    private DynamicJavaMailSender dynamicMailSender;
    private PlatformEmailService service;

    @BeforeEach
    void setUp() {
        mailSender = mock(JavaMailSender.class);
        dynamicMailSender = mock(DynamicJavaMailSender.class);
        service = new PlatformEmailService(mailSender, dynamicMailSender);
        ReflectionTestUtils.setField(service, "fromAddress", "noreply@example.com");
        ReflectionTestUtils.setField(service, "appName", "Nubase");
    }

    @Test
    void sendOtpRethrowsMailFailure() {
        MimeMessage message = new MimeMessage(Session.getInstance(new Properties()));
        when(mailSender.createMimeMessage()).thenReturn(message);
        when(dynamicMailSender.resolveFromAddress("noreply@example.com")).thenReturn("noreply@example.com");
        doThrow(new MailSendException("smtp failed")).when(mailSender).send(any(MimeMessage.class));

        assertThatThrownBy(() -> service.sendOtp("dev@example.com", "123456", Purpose.PASSWORD_CHANGE, 600))
                .isInstanceOf(PlatformEmailDeliveryException.class)
                .hasMessage("Could not send verification email")
                .hasCauseInstanceOf(MailSendException.class);
    }
}
