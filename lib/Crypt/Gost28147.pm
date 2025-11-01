package Crypt::Gost28147;
use strict;
use warnings;

use Crypt::Gost28147::SBoxes ();
use Crypt::Gost28147::BlockCipher ();
use Crypt::Gost28147::Modes ();

our $VERSION = '0.01';

sub new {
  my ($class, %args) = @_;
  my $self = {
    key  => $args{key},
    sbox => $args{sbox} || 'default',
  };
  die 'key (32 bytes) required' unless defined $self->{key} && length($self->{key}) == 32;
  bless $self, $class;
  return $self;
}

sub encrypt {
  my ($self, $data, $opts) = @_;
  $opts ||= {};
  $opts->{key}  = $self->{key};
  $opts->{sbox} = $self->{sbox};
  return Crypt::Gost28147::Modes->encrypt($data, $opts);
}

sub decrypt {
  my ($self, $data, $opts) = @_;
  $opts ||= {};
  $opts->{key}  = $self->{key};
  $opts->{sbox} = $self->{sbox};
  return Crypt::Gost28147::Modes->decrypt($data, $opts);
}

sub mac {
  my ($self, $data, $opts) = @_;
  $opts ||= {};
  $opts->{key}  = $self->{key};
  $opts->{sbox} = $self->{sbox};
  return Crypt::Gost28147::Modes->mac($data, $opts);
}

1;

# POD
=pod

=head1 NAME

Crypt::Gost28147 - Pure-Perl implementation of GOST 28147-89 (Magma)

=head1 SYNOPSIS

  use Crypt::Gost28147;
  my $g = Crypt::Gost28147->new(
    key  => pack('H*','00'x64),
    sbox => 'default',
  );
  my $ct  = $g->encrypt($pt, { mode=>'cbc', iv=>$iv });
  my $pt2 = $g->decrypt($ct, { mode=>'cbc', iv=>$iv });
  my $mac = $g->mac($pt);

=cut


