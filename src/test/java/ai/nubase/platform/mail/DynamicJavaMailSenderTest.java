package ai.nubase.platform.mail;

import ai.nubase.platform.service.PlatformSettingsService;
import org.junit.jupiter.api.Test;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Map;
import java.util.Properties;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class DynamicJavaMailSenderTest {

    @Test
    void port465EnablesSmtpsAndDisablesStarttls() {
        PlatformSettingsService settings = mock(PlatformSettingsService.class);
        when(settings.getCategory(DynamicJavaMailSender.CATEGORY)).thenReturn(Map.of(
                "host", "smtp.qq.com",
                "port", "465",
                "username", "mailer@example.com",
                "password", "secret",
                "starttls_enabled", "true"
        ));
        DynamicJavaMailSender sender = new DynamicJavaMailSender(settings);

        sender.init();

        JavaMailSenderImpl delegate = (JavaMailSenderImpl) ReflectionTestUtils.getField(sender, "delegate");
        assertThat(delegate).isNotNull();
        assertThat(delegate.getHost()).isEqualTo("smtp.qq.com");
        assertThat(delegate.getPort()).isEqualTo(465);

        Properties props = delegate.getJavaMailProperties();
        assertThat(props.getProperty("mail.smtp.ssl.enable")).isEqualTo("true");
        assertThat(props.getProperty("mail.smtp.starttls.enable")).isEqualTo("false");
        assertThat(props.getProperty("mail.smtp.auth")).isEqualTo("true");
    }

    @Test
    void explicitSslFalseKeepsStarttlsModeOnPort465() {
        PlatformSettingsService settings = mock(PlatformSettingsService.class);
        when(settings.getCategory(DynamicJavaMailSender.CATEGORY)).thenReturn(Map.of(
                "host", "smtp.example.test",
                "port", "465",
                "ssl_enabled", "false",
                "starttls_enabled", "true"
        ));
        DynamicJavaMailSender sender = new DynamicJavaMailSender(settings);

        sender.init();

        JavaMailSenderImpl delegate = (JavaMailSenderImpl) ReflectionTestUtils.getField(sender, "delegate");
        assertThat(delegate).isNotNull();

        Properties props = delegate.getJavaMailProperties();
        assertThat(props.getProperty("mail.smtp.ssl.enable")).isEqualTo("false");
        assertThat(props.getProperty("mail.smtp.starttls.enable")).isEqualTo("true");
    }
}
