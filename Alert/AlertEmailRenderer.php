<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Alert;

use Mautic\CoreBundle\Helper\CoreParametersHelper;
use MauticPlugin\MauticSecurityPatcheBundle\DTO\SecurityAlert;

/**
 * Monta o e-mail do alerta (HTML + texto).
 *
 * Os detalhes trazem dados do atacante (nome de arquivo, rota, IP): todo valor
 * passa por htmlspecialchars no HTML. O link da instância fica atrás de um
 * botão, porque o envio da instância pode reescrever links (rastreamento de
 * cliques) e a URL reescrita fica ilegível no corpo.
 */
class AlertEmailRenderer
{
    private const SEVERITY = [
        SecurityAlert::SEVERITY_CRITICAL => ['Crítico', '#b42318', '#fef3f2'],
        SecurityAlert::SEVERITY_WARNING  => ['Atenção', '#b54708', '#fffaeb'],
    ];

    private const GUIDANCE = [
        'upload_blocked'         => 'O upload foi recusado e o arquivo, apagado. Se o mesmo IP insistir, bloqueie-o no firewall.',
        'session_user_swap'      => 'A sessão foi encerrada. Indica cookie de sessão forjado ou roubado: troque a senha do usuário que aparece como alvo e confira os acessos desse IP.',
        'admin_added_outside_ui' => 'Confira se você conhece esse admin. Se não, despublique o usuário, troque as senhas dos admins e investigue o acesso ao banco de dados.',
        'admin_added'            => 'Confirme com quem criou se esse admin era esperado.',
        'admin_password_changed' => 'Confirme com o dono da conta se foi ele quem trocou a senha.',
        'exposure'               => 'Há arquivo sensível acessível pela web. Bloqueie o acesso no servidor web e troque os segredos que estavam nele.',
        'suspicious_files'       => 'Confira cada arquivo antes de apagar: ele pode ser evidência de invasão. Rode mautic:security:scan para ver a lista completa.',
        'system_writable'        => 'Quem executar código pelo PHP consegue trocar esses arquivos e virar root. Devolva o dono para root (compare com outro servidor igual) e confira com dpkg --verify se algum binário foi alterado.',
        'test'                   => 'Nada a fazer: é só um teste do canal de alertas.',
    ];

    public function __construct(private CoreParametersHelper $parameters)
    {
    }

    public function subject(SecurityAlert $alert): string
    {
        return sprintf('[Segurança · %s] %s — %s', $this->severity($alert)[0], $alert->title, $this->host());
    }

    public function localTime(?\DateTimeInterface $when = null): string
    {
        $timezone = (string) $this->parameters->get('default_timezone', '') ?: date_default_timezone_get();

        try {
            $tz = new \DateTimeZone($timezone);
        } catch (\Exception) {
            $tz = new \DateTimeZone('UTC');
        }

        $local = \DateTimeImmutable::createFromInterface($when ?? new \DateTimeImmutable())->setTimezone($tz);

        return $local->format('d/m/Y \à\s H:i:s').' ('.$tz->getName().')';
    }

    public function text(SecurityAlert $alert, string $footer, ?\DateTimeInterface $when = null): string
    {
        $lines = [
            $alert->title,
            str_repeat('=', mb_strlen($alert->title)),
            '',
            'Severidade: '.$this->severity($alert)[0],
            'Quando:     '.$this->localTime($when),
            'Instância:  '.$this->host(),
            'Servidor:   '.(string) gethostname(),
            '',
            'Detalhes',
            '--------',
        ];

        foreach ($alert->details as $key => $value) {
            $lines[] = $key.': '.$value;
        }

        if (isset(self::GUIDANCE[$alert->type])) {
            array_push($lines, '', 'O que fazer', '-----------', self::GUIDANCE[$alert->type]);
        }

        array_push($lines, '', '-- ', $footer);

        return implode("\n", $lines);
    }

    public function html(SecurityAlert $alert, string $footer, ?\DateTimeInterface $when = null): string
    {
        [$label, $color, $background] = $this->severity($alert);
        $e                            = static fn ($v): string => htmlspecialchars((string) $v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $siteUrl                      = (string) $this->parameters->get('site_url', '');

        $rows = '';
        foreach ($alert->details as $key => $value) {
            $rows .= '<tr>'
                .'<td style="padding:8px 12px;border-top:1px solid #eaecf0;color:#475467;font-weight:600;vertical-align:top;white-space:nowrap;">'.$e($key).'</td>'
                .'<td style="padding:8px 12px;border-top:1px solid #eaecf0;color:#101828;word-break:break-all;">'.nl2br($e($value)).'</td>'
                .'</tr>';
        }

        $meta = '';
        foreach (['Quando' => $this->localTime($when), 'Instância' => $this->host(), 'Servidor' => (string) gethostname()] as $key => $value) {
            $meta .= '<tr><td style="padding:2px 12px 2px 0;color:#475467;">'.$e($key).'</td><td style="padding:2px 0;color:#101828;font-weight:600;">'.$e($value).'</td></tr>';
        }

        $guidance = isset(self::GUIDANCE[$alert->type])
            ? '<div style="margin:20px 0 0;padding:12px 16px;background:#f9fafb;border-left:4px solid '.$color.';color:#101828;">'
                .'<div style="font-weight:600;margin-bottom:4px;">O que fazer</div>'.$e(self::GUIDANCE[$alert->type]).'</div>'
            : '';

        $button = preg_match('#^https?://#i', $siteUrl)
            ? '<div style="margin:24px 0 0;"><a href="'.$e($siteUrl).'" style="display:inline-block;padding:10px 20px;background:#1d2939;color:#ffffff;text-decoration:none;border-radius:6px;font-weight:600;">Abrir o Mautic</a></div>'
            : '';

        return '<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8"><title>'.$e($alert->title).'</title></head>'
            .'<body style="margin:0;padding:24px;background:#f2f4f7;font-family:Segoe UI,Arial,sans-serif;font-size:14px;line-height:1.5;">'
            .'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:640px;margin:0 auto;background:#ffffff;border:1px solid #eaecf0;border-radius:8px;border-collapse:separate;">'
            .'<tr><td style="padding:16px 24px;background:'.$background.';border-bottom:3px solid '.$color.';border-radius:8px 8px 0 0;">'
            .'<span style="display:inline-block;padding:2px 10px;background:'.$color.';color:#ffffff;border-radius:12px;font-size:12px;font-weight:700;text-transform:uppercase;">'.$e($label).'</span>'
            .'<div style="margin-top:8px;font-size:18px;font-weight:700;color:#101828;">'.$e($alert->title).'</div>'
            .'</td></tr>'
            .'<tr><td style="padding:20px 24px;">'
            .'<table role="presentation" cellpadding="0" cellspacing="0">'.$meta.'</table>'
            .('' !== $rows ? '<div style="margin:20px 0 6px;font-weight:600;color:#101828;">Detalhes</div><table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border:1px solid #eaecf0;border-radius:6px;border-collapse:separate;font-size:13px;">'.$rows.'</table>' : '')
            .$guidance
            .$button
            .'</td></tr>'
            .'<tr><td style="padding:12px 24px;border-top:1px solid #eaecf0;color:#667085;font-size:12px;">'.$e($footer).'</td></tr>'
            .'</table></body></html>';
    }

    /**
     * @return array{0: string, 1: string, 2: string}
     */
    private function severity(SecurityAlert $alert): array
    {
        return self::SEVERITY[$alert->severity] ?? self::SEVERITY[SecurityAlert::SEVERITY_WARNING];
    }

    private function host(): string
    {
        return parse_url((string) $this->parameters->get('site_url', ''), PHP_URL_HOST) ?: (string) gethostname();
    }
}
