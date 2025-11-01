use strict;
use warnings;
use ExtUtils::MakeMaker;

WriteMakefile(
  NAME             => 'Crypt::Gost28147',
  VERSION_FROM     => 'lib/Crypt/Gost28147.pm',
  ABSTRACT         => 'Pure-Perl GOST 28147-89 (Magma) cipher with modes and MAC',
  AUTHOR           => 'You <you@example.com>',
  LICENSE          => 'mit',
  MIN_PERL_VERSION => '5.008',
  PREREQ_PM        => {},
  TEST_REQUIRES    => { 'Test::More' => 0 },
);


