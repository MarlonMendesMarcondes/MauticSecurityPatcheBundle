<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Tests\Unit\Alert;

use Mautic\CoreBundle\Helper\CoreParametersHelper;
use Mautic\IntegrationsBundle\Helper\IntegrationsHelper;
use Mautic\IntegrationsBundle\Integration\Interfaces\IntegrationInterface;
use Mautic\PluginBundle\Entity\Integration;
use MauticPlugin\MauticSecurityPatcheBundle\Alert\ResponsibleContacts;
use PHPUnit\Framework\TestCase;

class ResponsibleContactsTest extends TestCase
{
    /**
     * @param array<string, mixed> $config
     */
    private function contacts(?string $fromPlugin, array $config = []): ResponsibleContacts
    {
        $helper = $this->createMock(IntegrationsHelper::class);

        if (null === $fromPlugin) {
            $helper->method('getIntegration')->willThrowException(new \RuntimeException('card não salvo'));
        } else {
            $entity = new Integration();
            $entity->setFeatureSettings(['integration' => [ResponsibleContacts::FIELD => $fromPlugin]]);
            $integration = $this->createMock(IntegrationInterface::class);
            $integration->method('getIntegrationConfiguration')->willReturn($entity);
            $helper->method('getIntegration')->willReturn($integration);
        }

        $parameters = $this->createMock(CoreParametersHelper::class);
        $parameters->method('get')->willReturnCallback(fn (string $name, $default = null) => $config[$name] ?? $default);

        return new ResponsibleContacts($helper, $parameters);
    }

    public function testLeEmailsDoCardDoPlugin(): void
    {
        $this->assertSame(['mmendes@exemplo.com.br', 'outro@exemplo.com.br'], $this->contacts(' MMendes@exemplo.com.br, outro@exemplo.com.br;invalido ')->emails());
    }

    public function testJuntaComOsExtrasDoLocalPhpSemRepetir(): void
    {
        $emails = $this->contacts('mmendes@exemplo.com.br', ['security_alert_email' => ['seguranca@exemplo.com.br', 'mmendes@exemplo.com.br']])->emails();

        $this->assertSame(['mmendes@exemplo.com.br', 'seguranca@exemplo.com.br'], $emails);
    }

    public function testCardNaoSalvoUsaSoOLocalPhp(): void
    {
        $this->assertSame(['seguranca@exemplo.com.br'], $this->contacts(null, ['security_alert_email' => 'seguranca@exemplo.com.br'])->emails());
        $this->assertSame([], $this->contacts(null)->emails());
    }
}
