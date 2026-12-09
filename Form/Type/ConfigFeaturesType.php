<?php

declare(strict_types=1);

namespace MauticPlugin\MauticSecurityPatcheBundle\Form\Type;

use MauticPlugin\MauticSecurityPatcheBundle\Alert\ResponsibleContacts;
use Symfony\Component\Form\AbstractType;
use Symfony\Component\Form\Extension\Core\Type\TextType;
use Symfony\Component\Form\FormBuilderInterface;
use Symfony\Component\Validator\Constraints\Callback;
use Symfony\Component\Validator\Context\ExecutionContextInterface;

/**
 * Aba "Recursos" do card do plugin: quem é avisado dos alertas de segurança.
 */
class ConfigFeaturesType extends AbstractType
{
    public function buildForm(FormBuilderInterface $builder, array $options): void
    {
        $builder->add(
            ResponsibleContacts::FIELD,
            TextType::class,
            [
                'label'      => 'mautic.security_patche.responsible_emails',
                'label_attr' => ['class' => 'control-label'],
                'required'   => false,
                'attr'       => [
                    'class'       => 'form-control',
                    'placeholder' => 'responsavel@empresa.com.br',
                    'tooltip'     => 'mautic.security_patche.responsible_emails.tooltip',
                ],
                'constraints' => [
                    new Callback(static function (?string $value, ExecutionContextInterface $context): void {
                        foreach (ResponsibleContacts::split((string) $value) as $email) {
                            if (false === filter_var($email, FILTER_VALIDATE_EMAIL)) {
                                $context->buildViolation('E-mail inválido: {{ email }}')
                                    ->setParameter('{{ email }}', $email)
                                    ->addViolation();
                            }
                        }
                    }),
                ],
            ]
        );
    }
}
